//! The transformations of SecLang (`t:lowercase`, `t:urlDecodeUni`, ...):
//! the names a rule may give after `t:`. What each does is the engine's.

macro_rules! transformations {
    ($($(#[$doc:meta])* $variant:ident $name:literal $(| $alias:literal)*,)*) => {
        /// A transformation, as rules name it.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum TransformationName {
            $($(#[$doc])* $variant,)*
        }

        impl TransformationName {
            /// Every transformation, in the order of their names.
            pub const ALL: &'static [TransformationName] = &[$(TransformationName::$variant,)*];

            /// The name as the SecLang reference spells it, without `t:`.
            pub fn name(self) -> &'static str {
                match self { $(TransformationName::$variant => $name,)* }
            }

            /// The names rules may use, [`Self::name`] first.
            pub fn names(self) -> &'static [&'static str] {
                match self { $(TransformationName::$variant => &[$name $(, $alias)*],)* }
            }
        }
    };
}

transformations! {
    Base64Decode "base64Decode",
    Base64DecodeExt "base64DecodeExt",
    Base64Encode "base64Encode",
    CmdLine "cmdLine",
    CompressWhitespace "compressWhitespace",
    CssDecode "cssDecode",
    EscapeSeqDecode "escapeSeqDecode",
    HexDecode "hexDecode",
    HexEncode "hexEncode",
    HtmlEntityDecode "htmlEntityDecode",
    JsDecode "jsDecode",
    Length "length",
    LowerCase "lowercase",
    Md5 "md5",
    /// `t:none`: changes nothing; rules use it to discard the
    /// transformations listed before it.
    None "none",
    NormalisePath "normalisePath" | "normalizePath",
    NormalisePathWin "normalisePathWin" | "normalizePathWin",
    ParityEven7bit "parityEven7bit",
    ParityOdd7bit "parityOdd7bit",
    ParityZero7bit "parityZero7bit",
    RemoveComments "removeComments",
    RemoveCommentsChar "removeCommentsChar",
    RemoveNulls "removeNulls",
    RemoveWhitespace "removeWhitespace",
    ReplaceComments "replaceComments",
    ReplaceNulls "replaceNulls",
    Sha1 "sha1",
    /// `t:sha256`: not a transformation of the original ModSecurity.
    Sha256 "sha256",
    SqlHexDecode "sqlHexDecode",
    Trim "trim",
    TrimLeft "trimLeft",
    TrimRight "trimRight",
    UpperCase "uppercase",
    UrlDecode "urlDecode",
    UrlDecodeUni "urlDecodeUni",
    UrlEncode "urlEncode",
    Utf8ToUnicode "utf8toUnicode",
}

impl TransformationName {
    /// The transformation a rule names after `t:`, whatever its case.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|t| t.names().iter().any(|n| n.eq_ignore_ascii_case(name)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for &t in TransformationName::ALL {
            for name in t.names() {
                assert_eq!(TransformationName::from_name(name), Some(t));
                assert_eq!(TransformationName::from_name(&name.to_ascii_uppercase()), Some(t));
            }
        }
        assert_eq!(TransformationName::from_name("normalizePathWin"), Some(TransformationName::NormalisePathWin));
        for unknown in ["trimLeftX", "transformation", ""] {
            assert_eq!(TransformationName::from_name(unknown), None);
        }
    }
}
