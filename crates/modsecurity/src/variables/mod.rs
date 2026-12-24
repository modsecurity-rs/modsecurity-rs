//! `variables`: the targets of rules.
//!
//! [`variable::Variable`] is a target; [`new_variable`] builds it from the
//! variable the parser read. The variables that hold what the transaction
//! was given are in the `modsecurity-variables` crate ([`table`]). The
//! ones with logic of their own have a module here ([`rule`],
//! [`env`](mod@env), [`xml`] and the [`computed`] ones, as `TIME`), but
//! for the collections (`TX`, `IP`, ...), which have a crate.

pub(crate) mod computed;
pub mod env;
pub mod rule;
pub mod variable;
pub mod xml;

/// The resolved values and their origin (the `modsecurity-types` crate).
pub(crate) use modsecurity_types::{variable_origin, variable_value};

use crate::collection::Persistent;
pub use modsecurity_seclang::{Selector, VariableName};
use modsecurity_variables::table;
use variable::{Source, Variable};

/// The variable `name` of the transaction, and which of its values
/// `selector` selects. (A variable without keys comes without a selector:
/// the parser refuses `REQUEST_METHOD:foo`.) The `!` and `&` modifiers are
/// applied by the caller.
pub fn new_variable(name: VariableName, selector: Selector) -> Result<Variable, String> {
    use VariableName as V;

    match (name, selector) {
        // The text between the slashes of `ENV:/name/` and `XML:/a/b/` is
        // the key: they have no regular expressions.
        (V::Env, Selector::All) => Ok(Variable::new(name, None, Source::Env)),
        (V::Env, Selector::Key(key) | Selector::Regex(key)) => Ok(Variable::new(name, Some(&key), Source::Env)),
        (V::Xml, Selector::All) => Ok(Variable::new(name, None, Source::XmlDocument)),
        (V::Xml, Selector::Key(path) | Selector::Regex(path)) => Ok(Variable::new(name, Some(&path), Source::XmlPath)),
        (name, Selector::All) => Ok(Variable::new(name, None, source(name, variable::Selector::All))),
        (name, Selector::Key(key)) => {
            Ok(Variable::new(name, Some(&key), source(name, variable::Selector::Key(key.clone()))))
        }
        // Named after its collection as `ARGS:regex(<expression>)`.
        (name, Selector::Regex(pattern)) => {
            let selector = variable::Selector::regex(&pattern)?;
            Ok(Variable::new(name, Some(&format!("regex({pattern})")), source(name, selector)))
        }
    }
}

/// Where the values of the variable `name` come from.
fn source(name: VariableName, selector: variable::Selector) -> Source {
    let name_of = |table_name: &str| table_name == name.name();
    if let Some(v) = table::MULTI.iter().find(|v| name_of(v.name)) {
        return Source::Multi(v.get, selector);
    }
    if let Some(v) = table::names_of(name_of) {
        return Source::Names(v.get, selector);
    }
    // `RESOURCE` is the persistent collection: the single variable of
    // that name is the value `setrsc` sets, which only Lua reads.
    if name != VariableName::Resource
        && let Some(v) = table::SINGLE.iter().find(|v| name_of(v.name))
    {
        return Source::Single(v.get);
    }
    match name {
        VariableName::Tx => Source::Tx(selector),
        VariableName::Rule => Source::Rule(selector),
        name => match Persistent::parse(name.name().as_bytes()) {
            Some(collection) => Source::Persistent(collection, selector),
            // `TIME`, `DURATION`, ... (the `computed` module).
            None => Source::Computed(name),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::rules_set::RulesBuilder;

    fn var(name: VariableName, selector: Selector) -> Variable {
        new_variable(name, selector).unwrap()
    }

    /// Every variable of SecLang has a source, is named as it is there,
    /// and is evaluated (a variable without a source of its own is a
    /// computed one, which would panic otherwise).
    #[test]
    fn every_variable() {
        let ms = crate::ModSecurity::new();
        let rules = RulesBuilder::new().build();
        let t = crate::Transaction::new(&ms, &rules, None);
        let rule = crate::rule::Rule::new(Default::default(), "", 0, crate::rule::RuleKind::SecAction);
        for &name in VariableName::ALL {
            let v = var(name, Selector::All);
            assert_eq!((v.full_name(), v.collection_name(), v.name()), (name.name(), name.name(), ""));
            v.evaluate(&t, &rule, &mut Vec::new());
        }
    }

    /// Every variable of the table is named as a variable of SecLang (the
    /// crate of the table does not know the language).
    #[test]
    fn the_table_names_variables_of_seclang() {
        let names = table::SINGLE
            .iter()
            .map(|v| v.name)
            .chain(table::MULTI.iter().flat_map(|v| [Some(v.name), v.names]).flatten());
        for name in names {
            assert!(VariableName::ALL.iter().any(|v| v.name() == name), "{name}");
        }
    }

    #[test]
    fn keys() {
        for &name in VariableName::ALL.iter().filter(|name| name.has_keys()) {
            let v = var(name, Selector::Key("foo".into()));
            assert_eq!(v.full_name(), format!("{}:foo", name.name()));
            assert_eq!((v.collection_name(), v.name()), (name.name(), "foo"));
            assert!(v.regex().is_none());

            let v = var(name, Selector::Regex("^f".into()));
            // They have no regular expressions: it is the key.
            if matches!(name, VariableName::Env | VariableName::Xml) {
                assert_eq!(v.full_name(), format!("{}:^f", name.name()));
                assert!(v.regex().is_none());
            } else {
                assert_eq!(v.full_name(), format!("{}:regex(^f)", name.name()));
                assert_eq!(v.regex().map(|r| r.pattern()), Some("^f"));
            }
        }
    }

    /// A regex selector that does not compile refuses the configuration,
    /// in every place a selector is written. (Such a regex used to match
    /// nothing: `SecRule ARGS:/(/ ...` loaded and inspected no value.)
    #[test]
    fn invalid_selector_regexes_refuse_the_configuration() {
        let refused = |conf: &str| {
            let mut rules = RulesBuilder::new();
            let error = rules.load(conf).expect_err(conf);
            assert!(error.message().contains("Invalid regular expression: ("), "{conf}: {error}");
        };
        for target in
            ["ARGS:/(/", "ARGS_NAMES:/(/", "REQUEST_HEADERS:/(/", "RULE:/(/", "TX:/(/", "IP:/(/", "ARGS|!ARGS:/(/"]
        {
            refused(&format!("SecRule {target} \"@rx x\" \"id:1,phase:1,pass\""));
        }
        refused("SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,msg:'%{ARGS:/(/}'\"");
        refused("SecRule ARGS \"@rx x\" \"id:1,phase:1,pass\"\nSecRuleUpdateTargetById 1 \"!ARGS:/(/\"");
        refused("SecAuditLogRelevantStatus \"(\"");

        // Valid ones load; ENV and XML take the text between the slashes as a key.
        let mut rules = RulesBuilder::new();
        rules.load("SecRule ARGS:/^a(b)?$/|!ARGS:/c+/|ENV:/(/|XML:/(/ \"@rx x\" \"id:1,phase:1,pass\"").unwrap();
        let invalid = new_variable(VariableName::Args, Selector::Regex("(".into()));
        assert!(invalid.unwrap_err().starts_with("Invalid regular expression: ("));
    }
}
