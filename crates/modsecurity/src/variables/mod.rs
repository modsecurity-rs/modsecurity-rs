//! `variables`: the targets of rules.
//!
//! [`variable::Variable`] is a target; [`new_variable`] builds it from the
//! variable the parser read. The variables that only read a value of the
//! transaction are declared in [`table`]. The ones with logic of their own have a
//! module ([`rule`], [`env`](mod@env), [`xml`] and the [`computed`] ones, as
//! `TIME`), but for the collections (`TX`, `IP`, ...), which have a crate.

pub(crate) mod computed;
pub mod env;
pub mod matches;
pub mod multi;
pub mod rule;
pub mod single;
pub(crate) mod table;
pub mod variable;
pub mod xml;

/// The resolved values and their origin (the `modsecurity-types` crate).
pub(crate) use modsecurity_types::{variable_origin, variable_value};

use crate::collection::Persistent;
use modsecurity_native::regex::{Case, Lines, Regex};
pub use modsecurity_seclang::{Selector, VariableName};
use variable::{Source, Variable};

/// The regular expression of a `COLLECTION:/regex/` selector does not
/// compile: the pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidRegex(String);

impl std::fmt::Display for InvalidRegex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid regular expression: {}", self.0)
    }
}

impl std::error::Error for InvalidRegex {}

/// Compiles the regex of a `COLLECTION:/regex/` selector: case
/// insensitive, multi-line.
pub(crate) fn selector_regex(pattern: &str) -> Result<Regex, InvalidRegex> {
    Regex::compile(pattern.as_bytes(), Case::Insensitive, Lines::Multi).map_err(|_| InvalidRegex(pattern.to_string()))
}

/// The variable `name` of the transaction, and which of its values
/// `selector` selects. (A variable without keys comes without a selector:
/// the parser refuses `REQUEST_METHOD:foo`.) The `!` and `&` modifiers are
/// applied by the caller.
pub fn new_variable(name: VariableName, selector: Selector) -> Result<Variable, InvalidRegex> {
    use VariableName as V;

    match (name, selector) {
        // The text between the slashes of `ENV:/name/` and `XML:/a/b/` is
        // the key: they have no regular expressions.
        (V::Env, Selector::All) => Ok(Variable::new(name, None, Source::Env)),
        (V::Env, Selector::Key(key) | Selector::Regex(key)) => Ok(Variable::new(name, Some(&key), Source::Env)),
        (V::Xml, Selector::All) => Ok(Variable::new(name, None, Source::XmlDocument)),
        (V::Xml, Selector::Key(path) | Selector::Regex(path)) => Ok(Variable::new(name, Some(&path), Source::XmlPath)),
        (name, selector) => {
            let (key, selector) = variable::Selector::new(selector)?;
            Ok(Variable::new(name, key.as_deref(), source(name, selector)))
        }
    }
}

/// Where the values of the variable `name` come from.
fn source(name: VariableName, selector: variable::Selector) -> Source {
    if let Some(v) = table::MULTI.iter().find(|v| v.name == name) {
        return Source::Multi(v.get, selector);
    }
    if let Some(v) = table::names_of(|names| names == name) {
        return Source::Names(v.get, selector);
    }
    if let Some(v) = table::SINGLE.iter().find(|v| v.seclang && v.name == name) {
        return Source::Single(v.get);
    }
    if let Some(computed) = computed::Computed::of(name) {
        return Source::Computed(computed);
    }
    match name {
        VariableName::Tx => Source::Tx(selector),
        VariableName::Rule => Source::Rule(selector),
        name => match Persistent::parse(name.name().as_bytes()) {
            Some(collection) => Source::Persistent(collection, selector),
            None => unreachable!("{name:?} has no source"),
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

    /// Every variable of SecLang has a source, and is named as it is there.
    #[test]
    fn every_variable() {
        for &name in VariableName::ALL {
            let v = var(name, Selector::All);
            assert_eq!((v.full_name(), v.collection_name(), v.name()), (name.name(), name.name(), ""));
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
        assert_eq!(invalid.unwrap_err(), InvalidRegex("(".into()));
    }
}
