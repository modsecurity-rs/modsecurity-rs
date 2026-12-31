//! The operators of SecLang, and the parameter each takes.

use std::borrow::Cow;

use crate::{MacroString, Piece};

/// What follows the name of an operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Takes {
    Nothing,
    Text,
    /// A regular expression: it is kept as written, since PCRE reads `\"`
    /// as `"` itself.
    Regex,
}

/// Declares [`OperatorName`]: each operator with its name, its other names
/// and the parameter it takes.
macro_rules! operators {
    ($($operator:ident $name:literal $(| $alias:literal)* $takes:ident,)*) => {
        /// An operator of SecLang.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum OperatorName {
            $($operator,)*
        }

        impl OperatorName {
            /// Every operator.
            pub const ALL: &'static [OperatorName] = &[$(OperatorName::$operator,)*];

            /// Its name, without the `@` (`pmFromFile`).
            pub fn name(self) -> &'static str {
                match self { $(OperatorName::$operator => $name,)* }
            }

            /// Its names: the one of [`Self::name`] first.
            pub fn names(self) -> &'static [&'static str] {
                match self { $(OperatorName::$operator => &[$name $(, $alias)*],)* }
            }

            fn takes(self) -> Takes {
                match self { $(OperatorName::$operator => Takes::$takes,)* }
            }
        }
    };
}

operators! {
    BeginsWith "beginsWith" Text,
    Contains "contains" Text,
    ContainsWord "containsWord" Text,
    DetectSqli "detectSQLi" Nothing,
    DetectXss "detectXSS" Nothing,
    EndsWith "endsWith" Text,
    Eq "eq" Text,
    FuzzyHash "fuzzyHash" Text,
    Ge "ge" Text,
    GeoLookup "geoLookup" Nothing,
    Gt "gt" Text,
    InspectFile "inspectFile" Text,
    IpMatch "ipMatch" Text,
    IpMatchFromFile "ipMatchF" | "ipMatchFromFile" Text,
    Le "le" Text,
    Lt "lt" Text,
    Pm "pm" Text,
    PmFromFile "pmFromFile" | "pmf" Text,
    Rbl "rbl" Text,
    Rx "rx" Regex,
    RxGlobal "rxGlobal" Regex,
    StrEq "streq" Text,
    StrMatch "strmatch" Text,
    UnconditionalMatch "unconditionalMatch" Nothing,
    ValidateByteRange "validateByteRange" Text,
    ValidateDtd "validateDTD" Text,
    ValidateSchema "validateSchema" Text,
    ValidateUrlEncoding "validateUrlEncoding" Nothing,
    ValidateUtf8Encoding "validateUtf8Encoding" Nothing,
    VerifyCc "verifyCC" Text,
    VerifyChallenge "verifyChallenge" Nothing,
    VerifyCpf "verifyCPF" Text,
    VerifySsn "verifySSN" Text,
    VerifySvnr "verifySVNR" Text,
    Within "within" Text,
}

/// The operators of ModSecurity 2 that are not implemented.
const NOT_SUPPORTED: [&str; 3] = ["GsbLookup", "Rsub", "ValidateHash"];

impl OperatorName {
    /// Whether it takes a parameter, which it then needs.
    pub fn takes_parameter(self) -> bool {
        self.takes() != Takes::Nothing
    }

    /// The operator named `name`, in any case and without the `@`.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|op| op.names().iter().any(|n| n.eq_ignore_ascii_case(name)))
    }
}

/// The operator `@name` with its parameter, or the message of the error.
/// `quoted` says that `param` is written between double quotes, where `\"`
/// is a quote.
pub(crate) fn read<'a>(
    name: &str,
    param: MacroString<'a>,
    quoted: bool,
) -> Result<(OperatorName, MacroString<'a>), String> {
    let Some(operator) = OperatorName::from_name(name) else {
        return Err(match NOT_SUPPORTED.iter().find(|n| n.eq_ignore_ascii_case(name)) {
            Some(name) => format!("Operator: {name} is not yet supported."),
            None => format!("Unknown operator: @{name}"),
        });
    };
    let param = match operator.takes() {
        // Spaces may come before the closing quote.
        Takes::Nothing if param.iter().all(|piece| quoted && is_spaces(piece)) => Vec::new(),
        Takes::Nothing => return Err(format!("The operator @{} takes no parameter.", operator.name())),
        _ if param.is_empty() => return Err(format!("The operator {} needs a parameter.", operator.name())),
        Takes::Text if quoted => param.into_iter().map(unescaped).collect(),
        Takes::Text | Takes::Regex => param,
    };
    Ok((operator, param))
}

fn is_spaces(piece: &Piece<'_>) -> bool {
    matches!(piece, Piece::Text(text) if text.iter().all(|&c| c == b' '))
}

fn unescaped(piece: Piece<'_>) -> Piece<'_> {
    match piece {
        Piece::Text(text) if text.contains(&b'\\') => Piece::Text(Cow::Owned(unescape_quotes(&text))),
        piece => piece,
    }
}

/// `\"` -> `"`, reading the backslashes as the grammar does: `\\` is two
/// characters of text (so `\\"` ends a quoted text, and `\\\"` is `\\"`).
fn unescape_quotes(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match (text[i], text.get(i + 1)) {
            (b'\\', Some(b'\\')) => {
                out.extend_from_slice(b"\\\\");
                i += 2;
            }
            (b'\\', Some(b'"')) => {
                out.push(b'"');
                i += 2;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for &op in OperatorName::ALL {
            for name in op.names() {
                assert_eq!(OperatorName::from_name(name), Some(op));
                assert_eq!(OperatorName::from_name(&name.to_ascii_uppercase()), Some(op));
            }
        }
        assert_eq!(OperatorName::from_name("PMF"), Some(OperatorName::PmFromFile));
        assert_eq!(OperatorName::from_name("ipMatchFromFile"), Some(OperatorName::IpMatchFromFile));
        for unknown in ["", "nosuch", "noMatch", "validateHash"] {
            assert_eq!(OperatorName::from_name(unknown), None, "{unknown}");
        }
    }

    /// The parameter read from the text `param`, or the error.
    fn param(name: &str, param: &str, quoted: bool) -> Result<String, String> {
        let pieces = if param.is_empty() { Vec::new() } else { vec![Piece::Text(param.as_bytes().into())] };
        read(name, pieces, quoted).map(|(_, pieces)| {
            let text = |piece: &Piece<'_>| match piece {
                Piece::Text(text) => String::from_utf8_lossy(text).into_owned(),
                Piece::Macro { .. } => unreachable!(),
            };
            pieces.iter().map(text).collect()
        })
    }

    #[test]
    fn parameters() {
        assert_eq!(param("streq", "a b ", true), Ok("a b ".to_string()));
        assert_eq!(param("streq", "", true).unwrap_err(), "The operator streq needs a parameter.");
        assert_eq!(param("detectSQLi", "", false), Ok(String::new()));
        assert_eq!(param("detectSQLi", "  ", true), Ok(String::new()));
        assert_eq!(param("detectSQLi", "x", true).unwrap_err(), "The operator @detectSQLi takes no parameter.");
        assert_eq!(param("detectSQLi", " ", false).unwrap_err(), "The operator @detectSQLi takes no parameter.");
        assert_eq!(param("nosuch", "x", true).unwrap_err(), "Unknown operator: @nosuch");
        assert_eq!(param("RSUB", "x", true).unwrap_err(), "Operator: Rsub is not yet supported.");
    }

    /// Between double quotes `\"` is a quote, but for a regular expression.
    #[test]
    fn escaped_quotes() {
        assert_eq!(param("streq", r#"a\"b"#, true), Ok(r#"a"b"#.to_string()));
        assert_eq!(param("streq", r#"a\\\"b\c\"#, true), Ok(r#"a\\"b\c\"#.to_string()));
        assert_eq!(param("streq", r#"a\"b"#, false), Ok(r#"a\"b"#.to_string()));
        assert_eq!(param("rx", r#"a\"b"#, true), Ok(r#"a\"b"#.to_string()));
    }
}
