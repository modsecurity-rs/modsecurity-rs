//! `variables`: the targets of rules.
//!
//! [`variable::Variable`] is a target; [`new_variable`] builds it from the
//! variable the parser read. The variables that hold what the transaction
//! was given are the fields of [`table::TransactionVariables`]; what a
//! variable is made of (one value, values under keys) is the
//! `modsecurity-variables` crate, which knows none of them by name. The
//! ones with logic of their own have a module here ([`rule`],
//! [`env`](mod@env), [`xml`], [`matches`] and the [`computed`] ones, as
//! `TIME`).

pub(crate) mod computed;
pub mod env;
pub mod matches;
mod persistent;
pub mod rule;
pub mod table;
pub mod variable;
pub mod xml;

use modsecurity_seclang::values::Persistent;
pub use modsecurity_seclang::{Selector, VariableName};
pub(crate) use modsecurity_variables::{VariableOrigin, VariableValue};
use table::Stored;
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
    match (table::stored(name), name) {
        (Some(Stored::Single(get)), _) => Source::Single(get),
        (Some(Stored::Multi(get)), _) => Source::Multi(get, selector),
        (Some(Stored::Names(get)), _) => Source::Names(get, selector),
        (None, VariableName::Tx) => Source::Tx(selector),
        (None, VariableName::Rule) => Source::Rule(selector),
        (None, name) => match Persistent::from_name(name.name()) {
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
