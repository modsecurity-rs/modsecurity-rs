//! The transformation action (`t:xxx`): a transformation of the
//! `modsecurity-transformations` crate, or a Lua script
//! (`t:lua:script.lua`), as an action of a rule.

use modsecurity_codec::classes::Classes;
use modsecurity_seclang::TransformationName;
pub use modsecurity_transformations::Transformation as TransformationKind;
use modsecurity_transformations::{Context, Scratch};

use crate::lua::ScriptTransformation;
use crate::transaction::Transaction;
use crate::utils::system::find_resource;

/// A transformation (`t:xxx`) of a rule: it rewrites the value of a
/// target before the operator is given it.
#[derive(Debug, Clone)]
pub struct Transformation {
    /// The name as written in the rule (e.g. `t:lowerCase`), which the
    /// debug log and the transformation paths print.
    name: Box<str>,
    kind: Kind,
}

#[derive(Debug, Clone)]
enum Kind {
    BuiltIn(TransformationKind),
    /// A script: `main(value)` returns the new value.
    Lua(ScriptTransformation),
}

impl Transformation {
    /// The transformation `name` (`lowercase`, `urlDecodeUni`, ..., in any
    /// case), as `t:<name>`; `None` when there is none of that name.
    pub fn named(name: &str) -> Option<Self> {
        Some(Transformation::of_rule(TransformationName::from_name(name)?, &format!("t:{name}")))
    }

    /// The transformation `transformation` of SecLang, which the rule wrote
    /// as `name`.
    pub(crate) fn of_rule(transformation: TransformationName, name: &str) -> Self {
        Transformation { name: name.into(), kind: Kind::BuiltIn(kind(transformation)) }
    }

    /// The transformation of the Lua script `script` (`t:lua:<script>`),
    /// named `name` as the rule wrote it. The script is looked for as
    /// `exec` looks for its own, and must define `main`.
    pub fn lua(script: &str, name: &str) -> Result<Self, String> {
        let lookup = find_resource(script, "");
        let Some(script) = lookup.path.filter(|_| !script.is_empty()) else {
            return Err(format!("t:lua: Script not found: {}", lookup.looked_at));
        };
        let lua = ScriptTransformation::load(&script).map_err(|e| format!("t:lua: {}", e))?;
        Ok(Transformation { name: name.into(), kind: Kind::Lua(lua) })
    }

    pub fn is_none(&self) -> bool {
        matches!(self.kind, Kind::BuiltIn(TransformationKind::None))
    }

    /// Whether the transformation gives back unchanged every value whose
    /// bytes are of these kinds. A script is not looked into.
    pub(crate) fn leaves_unchanged(&self, value: Classes) -> bool {
        matches!(self.kind, Kind::BuiltIn(kind) if kind.leaves_unchanged(value))
    }

    /// Whether the transformation gives a plain value for a plain value.
    pub(crate) fn keeps_plain(&self) -> bool {
        matches!(self.kind, Kind::BuiltIn(kind) if kind.keeps_plain())
    }

    /// Transforms `value` in the transaction `t`, with the space of
    /// `scratch`. Of the transaction, `urlDecodeUni` uses the map of
    /// `SecUnicodeMapFile`, when one is set with a code page. A script
    /// that fails leaves the value as it is, and says so in the debug log.
    pub(crate) fn apply(&self, value: &mut Vec<u8>, scratch: &mut Scratch, t: &Transaction<'_>) {
        match &self.kind {
            Kind::BuiltIn(kind) => {
                let config = t.rules.properties.unicode_map.as_ref().filter(|config| config.code_page > 0);
                kind.apply(value, scratch, &Context { unicode_map: config.map(|config| &*config.map) });
            }
            Kind::Lua(lua) => {
                if let Err(error) = lua.apply(value) {
                    crate::debug_log!(t, 2, "Failed to execute lua script: {}", error);
                }
            }
        }
    }

    /// Transforms `value` in place, in the transaction `t`.
    pub fn transform(&self, value: &mut Vec<u8>, t: &Transaction<'_>) {
        self.apply(value, &mut Scratch::default(), t);
    }

    /// The name as written in the rule (`t:lowercase`): what the debug log
    /// and a transformation path print.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// What each transformation of SecLang is. The two enums name them alike.
fn kind(transformation: TransformationName) -> TransformationKind {
    macro_rules! same {
        ($($variant:ident)*) => {
            match transformation {
                $(TransformationName::$variant => TransformationKind::$variant,)*
            }
        };
    }
    same! {
        Base64Decode Base64DecodeExt Base64Encode CmdLine CompressWhitespace
        CssDecode EscapeSeqDecode HexDecode HexEncode HtmlEntityDecode
        JsDecode Length LowerCase Md5 None
        NormalisePath NormalisePathWin ParityEven7bit ParityOdd7bit ParityZero7bit
        RemoveComments RemoveCommentsChar RemoveNulls RemoveWhitespace ReplaceComments
        ReplaceNulls Sha1 Sha256 SqlHexDecode Trim
        TrimLeft TrimRight UpperCase UrlDecode UrlDecodeUni
        UrlEncode Utf8ToUnicode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let named = |name| Transformation::named(name).unwrap();
        assert_eq!(named("trimLeft").name(), "t:trimLeft");
        assert!(matches!(named("TRIMLEFT").kind, Kind::BuiltIn(TransformationKind::TrimLeft)));
        assert!(Transformation::named("trimLeftX").is_none());
        assert!(named("none").is_none());
    }
}
