//! The transformation action (`t:xxx`): a transformation of the
//! `modsecurity-transformations` crate, as an action of a rule.

use modsecurity_transformations::Context;
pub use modsecurity_transformations::Transformation as TransformationKind;

use crate::actions::action::Action;
use crate::transaction::Transaction;

/// A transformation (`t:xxx`) of a rule: it rewrites the value of a
/// target before the operator is given it.
#[derive(Debug, Clone)]
pub struct Transformation {
    /// The name as written in the rule (e.g. `t:lowerCase`), which the
    /// debug log and the transformation paths print.
    name: String,
    pub kind: TransformationKind,
}

impl Transformation {
    pub fn new(kind: TransformationKind, name: &str) -> Self {
        Transformation { name: name.to_string(), kind }
    }

    /// The transformation `name` (`lowercase`, `urlDecodeUni`, ..., in any
    /// case), as `t:<name>`; `None` when there is none of that name.
    pub fn named(name: &str) -> Option<Self> {
        Some(Transformation::new(TransformationKind::from_name(name)?, &format!("t:{name}")))
    }

    pub fn is_none(&self) -> bool {
        self.kind == TransformationKind::None
    }

    /// Transforms `value` in place. Only `urlDecodeUni` uses the
    /// transaction: for the map of
    /// `SecUnicodeMapFile`, when one is set with a code page (without a
    /// transaction no map is used).
    pub fn transform(&self, value: &mut Vec<u8>, t: Option<&Transaction<'_>>) {
        self.kind.apply(value, &t.map(Self::context).unwrap_or_default());
    }

    /// What the transformations of a transaction use besides the value:
    /// the map of `SecUnicodeMapFile`, when one is set with a code page.
    pub(crate) fn context<'t>(t: &'t Transaction<'_>) -> Context<'t> {
        let config = &t.rules.properties.unicode_map_table;
        let mapped = config.set && config.unicode_code_page > 0;
        Context { unicode_map: if mapped { config.unicode_map_table.as_deref() } else { None } }
    }
}

impl Action for Transformation {
    fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;
    use crate::rules_set::RulesSet;
    use crate::rules_set::properties::UnicodeMapHolder;
    use std::sync::Arc;

    #[test]
    fn names() {
        let named = |name| Transformation::named(name).unwrap();
        assert_eq!(named("trimLeft").name(), "t:trimLeft");
        assert_eq!(named("TRIMLEFT").kind, TransformationKind::TrimLeft);
        assert!(Transformation::named("trimLeftX").is_none());
        assert!(named("none").is_none());
        let mut v = b"aB".to_vec();
        named("uppercase").transform(&mut v, None);
        assert_eq!(v, b"AB");
    }

    #[test]
    fn url_decode_uni_uses_the_configured_map() {
        let ms = ModSecurity::new();
        let mut rules = RulesSet::new();
        let mut table = UnicodeMapHolder::default();
        table.set(0x0391, b'A');
        let config = &mut rules.properties.unicode_map_table;
        config.set = true;
        config.unicode_code_page = 20127;
        config.unicode_map_table = Some(Arc::new(table));
        let tfn = Transformation::named("urlDecodeUni").unwrap();
        {
            let t = Transaction::new(&ms, &rules, None);
            let mut v = b"%u0391".to_vec();
            tfn.transform(&mut v, Some(&t));
            assert_eq!(v, b"A");
            // Without a transaction no map is used.
            let mut v = b"%u0391".to_vec();
            tfn.transform(&mut v, None);
            assert_eq!(v, b"\x91");
        }

        // Without a code page the map is ignored.
        rules.properties.unicode_map_table.unicode_code_page = 0;
        let t = Transaction::new(&ms, &rules, None);
        let mut v = b"%u0391".to_vec();
        tfn.transform(&mut v, Some(&t));
        assert_eq!(v, b"\x91");
    }
}
