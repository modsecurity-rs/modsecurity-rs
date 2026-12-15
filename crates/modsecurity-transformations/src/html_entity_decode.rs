//! The `t:htmlEntityDecode` transformation: decodes numeric and named HTML
//! entities.

use modsecurity_codec::in_place;
use modsecurity_compat::cnum::strtoll;

/// The non-breaking space of ISO 8859-1 (`&nbsp;`).
const NBSP: u8 = 0xa0;

/// The named entities of `t:htmlEntityDecode`: `(name, character)`.
///
/// A name is compared case-insensitively with the whole name in the input:
/// the lengths must be equal, so that a prefix is not decoded (`&ltest;`
/// is not `<` followed by `est`).
///
/// The contents are generated, not hand-curated: a hand-written list drifts
/// from the specification. They come
/// from `tools/gen-html-entities.py` of the original ModSecurity
/// repository, which reads <https://html.spec.whatwg.org/entities.json> and
/// emits a C++ table, translated to the array below. Regenerate the table
/// rather than edit it by hand:
///
/// ```text
/// curl -sSO https://html.spec.whatwg.org/entities.json
/// python3 tools/gen-html-entities.py entities.json
/// ```
///
/// It holds every entity that expands to a single code point in
/// U+0000..U+007F, plus NBSP (U+00A0) and SOFT HYPHEN (U+00AD): 44 entries.
///
/// Case-insensitive matching collapses these distinctions of the
/// specification:
/// - `&GT;` = U+003E wins over `&Gt;` = U+226B;
/// - `&LT;` = U+003C wins over `&Lt;` = U+226A;
/// - `&colon;` = U+003A wins over `&Colon;` = U+2237;
/// - `&verbar;` = U+007C wins over `&Verbar;` = U+2016;
/// - `&vert;` = U+007C wins over `&Vert;` = U+2016.
const NAMED_ENTITIES: &[(&[u8], u8)] = &[
    (b"amp", b'&'),
    (b"apos", b'\''),
    (b"ast", b'*'),
    (b"bsol", b'\\'),
    (b"colon", b':'),
    (b"comma", b','),
    (b"commat", b'@'),
    (b"diacriticalgrave", b'`'),
    (b"dollar", b'$'),
    (b"equals", b'='),
    (b"excl", b'!'),
    (b"grave", b'`'),
    (b"gt", b'>'),
    (b"hat", b'^'),
    (b"lbrace", b'{'),
    (b"lbrack", b'['),
    (b"lcub", b'{'),
    (b"lowbar", b'_'),
    (b"lpar", b'('),
    (b"lsqb", b'['),
    (b"lt", b'<'),
    (b"midast", b'*'),
    (b"nbsp", NBSP),
    (b"newline", b'\n'),
    (b"nonbreakingspace", NBSP),
    (b"num", b'#'),
    (b"percnt", b'%'),
    (b"period", b'.'),
    (b"plus", b'+'),
    (b"quest", b'?'),
    (b"quot", b'"'),
    (b"rbrace", b'}'),
    (b"rbrack", b']'),
    (b"rcub", b'}'),
    (b"rpar", b')'),
    (b"rsqb", b']'),
    (b"semi", b';'),
    (b"shy", 0xAD),
    (b"sol", b'/'),
    (b"tab", b'\t'),
    (b"underbar", b'_'),
    (b"verbar", b'|'),
    (b"vert", b'|'),
    (b"verticalline", b'|'),
];

fn lookup_named_entity(name: &[u8]) -> Option<u8> {
    NAMED_ENTITIES.iter().find(|(n, _)| n.len() == name.len() && n.eq_ignore_ascii_case(name)).map(|&(_, ch)| ch)
}

/// The entity `s` starts with: the byte it decodes to and its length. The
/// `;` that ends an entity is optional. Unknown entities are kept as they
/// are.
fn entity(s: &[u8]) -> Option<(u8, usize)> {
    let (byte, len) = match s {
        [b'&', b'#', b'x' | b'X', digits @ ..] => number(digits, 16).map(|(byte, len)| (byte, 3 + len))?,
        [b'&', b'#', digits @ ..] => number(digits, 10).map(|(byte, len)| (byte, 2 + len))?,
        [b'&', name @ ..] => {
            let len = name.iter().take_while(|c| c.is_ascii_alphanumeric()).count();
            (lookup_named_entity(&name[..len])?, 1 + len)
        }
        _ => return None,
    };
    Some((byte, if s.get(len) == Some(&b';') { len + 1 } else { len }))
}

/// The number at the start of `s`, in `radix` (10 or 16): the byte it
/// decodes to and its length. The byte is `(unsigned char) strtol(digits,
/// nullptr, radix)`, the low byte of the value, which saturates at
/// LONG_MAX on overflow.
fn number(s: &[u8], radix: u32) -> Option<(u8, usize)> {
    let len = s.iter().take_while(|&&c| char::from(c).is_digit(radix)).count();
    (len > 0).then(|| (strtoll(&s[..len], radix) as u8, len))
}

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    in_place::decode(value, |c| c == b'&', entity);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Transformation::HtmlEntityDecode;

    #[test]
    fn decodes() {
        assert_eq!(HtmlEntityDecode.of(b"&lt;&#65;&#x42&LT"), b"<AB<");
        assert_eq!(HtmlEntityDecode.of(b"&ltest;"), b"&ltest;");
        assert_eq!(HtmlEntityDecode.of(b"&#;&#x;&"), b"&#;&#x;&");
        assert_eq!(HtmlEntityDecode.of(b"&nbsp;"), vec![NBSP]);
        // strtol saturates at LONG_MAX -> 0xff
        assert_eq!(HtmlEntityDecode.of(b"&#99999999999999999999999;"), vec![0xff]);
        assert_eq!(HtmlEntityDecode.of(b"&#x1ffffffffffffffff;"), vec![0xff]);
        assert_eq!(HtmlEntityDecode.of(b"&#321;"), vec![321u32 as u8]);
    }

    #[test]
    fn named_entities_ignore_case() {
        assert_eq!(HtmlEntityDecode.of(b"&quot;&apos;&amp;&QUOT;&Amp;"), b"\"'&\"&");
        assert_eq!(HtmlEntityDecode.of(b"&lpar;&rpar;&sol;&bsol;"), b"()/\\");
        assert_eq!(HtmlEntityDecode.of(b"&shy;"), b"\xad");
    }

    /// The names of HTML5, with the case of the specification and in
    /// another case; names it does not have are kept.
    #[test]
    fn html5_names() {
        assert_eq!(HtmlEntityDecode.of(b"javascript&colon;alert(1)"), b"javascript:alert(1)");
        assert_eq!(HtmlEntityDecode.of(b"it&apos;s"), b"it's");
        assert_eq!(
            HtmlEntityDecode.of(
                b"&num;&dollar;&percnt;&lpar;&rpar;&ast;&plus;&comma;&period;&sol;&semi;&equals;&quest;&commat;&excl;"
            ),
            b"#$%()*+,./;=?@!"
        );
        assert_eq!(
            HtmlEntityDecode.of(b"&lbrack;&bsol;&rbrack;&lowbar;&grave;&lbrace;&verbar;&rbrace;&Hat;"),
            b"[\\]_`{|}^"
        );
        assert_eq!(
            HtmlEntityDecode.of(b"&lcub;&rcub;&lsqb;&rsqb;&vert;&VerticalLine;&midast;&UnderBar;&DiacriticalGrave;"),
            b"{}[]||*_`"
        );
        assert_eq!(HtmlEntityDecode.of(b"&NewLine;&Tab;&shy;&NonBreakingSpace;"), b"\n\t\xad\xa0");
        assert_eq!(HtmlEntityDecode.of(b"&dollar;&lcub;jndi&colon;ldap&rcub;"), b"${jndi:ldap}");
        assert_eq!(HtmlEntityDecode.of(b"&COLON;&Apos;"), b":'");
        assert_eq!(HtmlEntityDecode.of(b"&caret;&hyphen;&tilde;"), b"&caret;&hyphen;&tilde;");
        assert_eq!(HtmlEntityDecode.of(b"&ltest;&amped;&gtfoo;"), b"&ltest;&amped;&gtfoo;");
    }

    #[test]
    fn the_semicolon_is_optional() {
        assert_eq!(HtmlEntityDecode.of(b"&amp x"), b"& x");
        assert_eq!(HtmlEntityDecode.of(b"&#65abc"), b"Aabc");
        assert_eq!(HtmlEntityDecode.of(b"&#X41;"), b"A");
    }

    #[test]
    fn unknown_or_incomplete_entities_are_kept() {
        assert_eq!(HtmlEntityDecode.of(b"&ampx;"), b"&ampx;");
        assert_eq!(HtmlEntityDecode.of(b"&nosuch;"), b"&nosuch;");
        assert_eq!(HtmlEntityDecode.of(b"&;"), b"&;");
        assert_eq!(HtmlEntityDecode.of(b"a&"), b"a&");
        assert_eq!(HtmlEntityDecode.of(b"&#"), b"&#");
        assert_eq!(HtmlEntityDecode.of(b"&#x"), b"&#x");
        assert_eq!(HtmlEntityDecode.of(b"&#xg;"), b"&#xg;");
        assert_eq!(HtmlEntityDecode.of(b""), b"");
    }
}
