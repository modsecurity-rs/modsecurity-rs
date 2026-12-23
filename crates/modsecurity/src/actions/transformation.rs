//! The transformation action (`t:xxx`): a transformation of the
//! `modsecurity-transformations` crate, or a Lua script
//! (`t:lua:script.lua`), as an action of a rule.

pub use modsecurity_transformations::Transformation as TransformationKind;
use modsecurity_transformations::{Buffers, Classes, Context};

use crate::lua::LuaTransformation;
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
    Lua(LuaTransformation),
}

impl Transformation {
    pub fn new(kind: TransformationKind, name: &str) -> Self {
        Transformation { name: name.into(), kind: Kind::BuiltIn(kind) }
    }

    /// The transformation `name` (`lowercase`, `urlDecodeUni`, ..., in any
    /// case), as `t:<name>`; `None` when there is none of that name.
    pub fn named(name: &str) -> Option<Self> {
        Some(Transformation::new(TransformationKind::from_name(name)?, &format!("t:{name}")))
    }

    /// The transformation of the Lua script `script` (`t:lua:<script>`),
    /// named `name` as the rule wrote it. The script is looked for as
    /// `exec` looks for its own, and must define `main`.
    pub fn lua(script: &str, name: &str) -> Result<Self, String> {
        let lookup = find_resource(script, "");
        let Some(script) = lookup.path.filter(|_| !script.is_empty()) else {
            return Err(format!("t:lua: Script not found: {}", lookup.looked_at));
        };
        let lua = LuaTransformation::load(&script).map_err(|e| format!("t:lua: {}", e))?;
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

    /// Transforms `value`, with the `context` of `t` and the space of
    /// `buffers`. A script that fails leaves the value as it is, and says
    /// so in the debug log of `t`.
    pub(crate) fn apply(
        &self,
        value: &mut Vec<u8>,
        buffers: &mut Buffers,
        context: &Context<'_>,
        t: Option<&Transaction<'_>>,
    ) {
        match &self.kind {
            Kind::BuiltIn(kind) => kind.apply(value, buffers, context),
            Kind::Lua(lua) => {
                if let (Err(error), Some(t)) = (lua.apply(value), t) {
                    crate::ms_dbg!(t, 2, "Failed to execute lua script: {}", error);
                }
            }
        }
    }

    /// Transforms `value` in place. Only `urlDecodeUni` uses the
    /// transaction: for the map of
    /// `SecUnicodeMapFile`, when one is set with a code page (without a
    /// transaction no map is used).
    pub fn transform(&self, value: &mut Vec<u8>, t: Option<&Transaction<'_>>) {
        self.apply(value, &mut Buffers::default(), &t.map(Self::context).unwrap_or_default(), t);
    }

    /// What the transformations of a transaction use besides the value:
    /// the map of `SecUnicodeMapFile`, when one is set with a code page.
    pub(crate) fn context<'t>(t: &'t Transaction<'_>) -> Context<'t> {
        let config = t.rules.properties.unicode_map.as_ref().filter(|config| config.code_page > 0);
        Context { unicode_map: config.map(|config| &*config.map) }
    }
}

impl Transformation {
    /// The name as written in the rule (`t:lowercase`): what the debug log
    /// and a transformation path print.
    pub fn name(&self) -> &str {
        &self.name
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

    /// Without a transaction, `urlDecodeUni` uses no map.
    #[test]
    fn transform() {
        let of = |name, value: &[u8]| {
            let mut value = value.to_vec();
            Transformation::named(name).unwrap().transform(&mut value, None);
            value
        };
        assert_eq!(of("uppercase", b"aB"), b"AB");
        assert_eq!(of("urlDecodeUni", b"%u0391"), b"\x91");
    }
}
