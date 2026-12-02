//! SecRule targets and the resolution of variables by name.
//!
//! [`Variable`] is a SecRule target (`ARGS`, `TX:foo`, `&ARGS`,
//! `!ARGS:id`, ...). Every target is the same struct: its name, its key
//! exclusions and a [`Source`] saying where the values come from.

use crate::rule::Rule;
use crate::transaction::{Transaction, TransactionVariables};
use crate::variables::computed::Computed;
use crate::variables::multi::MultiVariable;
use crate::variables::persistent::Persistent;
use crate::variables::single::SingleVariable;
use crate::variables::variable_value::VariableValue;
use crate::variables::{VariableError, VariableSelector, env, rule, selector_regex, xml};
use modsecurity_native::regex::Regex;

pub use modsecurity_types::key_exclusions::{KeyExclusion, KeyExclusions};

// ---------------------------------------------------------------------------
// Variable
// ---------------------------------------------------------------------------

type Vars = TransactionVariables;

/// Which entries of a variable with keys are selected: `ARGS`, `ARGS:key`
/// or `ARGS:/regex/` (and the same for `TX`, the persistent collections
/// and `RULE`).
#[derive(Debug)]
pub(crate) enum Selector {
    All,
    Key(String),
    Regex(Regex),
}

impl Selector {
    /// The selector a rule wrote, and the name it gives the variable after
    /// its collection: none, the key, or `regex(<expression>)`.
    pub(crate) fn new(selector: VariableSelector) -> Result<(Option<String>, Selector), VariableError> {
        Ok(match selector {
            VariableSelector::None => (None, Selector::All),
            VariableSelector::DictElement(key) => (Some(key.clone()), Selector::Key(key)),
            VariableSelector::Regexp(r) => (Some(format!("regex({r})")), Selector::Regex(selector_regex(&r)?)),
        })
    }
}

/// Where the values of a variable come from.
#[derive(Debug)]
pub(crate) enum Source {
    /// A single valued variable of the transaction (`REQUEST_METHOD`).
    Single(fn(&Vars) -> &SingleVariable),
    /// A multi valued variable of the transaction (`ARGS`).
    Multi(fn(&Vars) -> &MultiVariable, Selector),
    /// The names of a multi valued variable (`ARGS_NAMES`); the function
    /// gives the variable (`ARGS`).
    Names(fn(&Vars) -> &MultiVariable, Selector),
    /// The `TX` collection.
    Tx(Selector),
    /// A persistent collection (`IP`, `GLOBAL`, ...).
    Persistent(Persistent, Selector),
    /// Properties of the rule being evaluated (`RULE:id`).
    Rule(Selector),
    /// The environment (`ENV`, `ENV:name`).
    Env,
    /// `XML`: the whole document, as a placeholder value.
    XmlDocument,
    /// `XML:/xpath`.
    XmlPath,
    /// A value computed on evaluation (`TIME`, `DURATION`, ...).
    Computed(Computed),
    /// `!VAR`: evaluates like `VAR`; rules subtract it from their targets.
    Exclusion(Box<Variable>),
    /// `&VAR`: the number of values of `VAR`.
    Count(Box<Variable>),
}

/// What a variable reads of `TX` (see [`Variable::tx_read`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxRead<'a> {
    /// `TX:key`: the value of the key, when it has one.
    Value(&'a str),
    /// `&TX:key`: how many values the key has (0 or 1).
    Count(&'a str),
}

/// A SecRule target: its name, the keys excluded from it and where its
/// values come from.
#[derive(Debug)]
pub struct Variable {
    /// `COLLECTION:name` (`ARGS:foo`), or the collection alone (`ARGS`).
    full_name: String,
    /// The length of the collection part of `full_name`.
    collection_len: usize,
    key_exclusion: KeyExclusions,
    source: Source,
}

impl Variable {
    /// The variable `collection` (`ARGS`), or `collection:name` when it has
    /// a name (`ARGS:foo`).
    pub(crate) fn new(collection: &str, name: Option<&str>, source: Source) -> Self {
        let full_name = match name {
            Some(name) => format!("{collection}:{name}"),
            None => collection.to_string(),
        };
        Variable { full_name, collection_len: collection.len(), key_exclusion: KeyExclusions::new(), source }
    }

    /// `!var`, named like `var`.
    pub fn exclusion(var: Variable) -> Self {
        Self::wrapping(var, Source::Exclusion)
    }

    /// `&var`, named like `var`.
    pub fn count(var: Variable) -> Self {
        Self::wrapping(var, Source::Count)
    }

    /// A variable named like `var` (without its key exclusions).
    fn wrapping(var: Variable, source: fn(Box<Variable>) -> Source) -> Self {
        Variable {
            full_name: var.full_name.clone(),
            collection_len: var.collection_len,
            key_exclusion: KeyExclusions::new(),
            source: source(Box::new(var)),
        }
    }

    /// The part after the `:` (`foo` of `ARGS:foo`); empty without one.
    pub fn name(&self) -> &str {
        self.full_name.get(self.collection_len + 1..).unwrap_or("")
    }

    /// The collection (`ARGS` of `ARGS:foo`).
    pub fn collection_name(&self) -> &str {
        &self.full_name[..self.collection_len]
    }

    pub fn full_name(&self) -> &str {
        &self.full_name
    }

    pub fn key_exclusion(&self) -> &KeyExclusions {
        &self.key_exclusion
    }

    /// Resolves the variable for `t`, appending the values to `l`. `rule`
    /// is the rule being evaluated, when there is one.
    pub fn evaluate(&self, t: &Transaction<'_>, rule: Option<&Rule>, l: &mut Vec<VariableValue>) {
        let ke = &self.key_exclusion;
        match &self.source {
            Source::Single(get) => get(&t.vars).evaluate_into(l),
            Source::Multi(get, selector) => {
                let set = get(&t.vars);
                match selector {
                    Selector::All => set.resolve_with_exclusions(l, ke, Some(t)),
                    Selector::Key(key) => set.resolve_key(key.as_bytes(), l),
                    Selector::Regex(r) => set.resolve_regular_expression_with_exclusions(r, l, ke, Some(t)),
                }
            }
            Source::Names(get, selector) => {
                let names = get(&t.vars).names();
                match selector {
                    Selector::All => names.resolve_with_exclusions(l, ke, Some(t)),
                    Selector::Key(key) => names.resolve_key(key.as_bytes(), l),
                    Selector::Regex(r) => names.resolve_regular_expression_with_exclusions(r, l, ke, Some(t)),
                }
            }
            Source::Tx(key) => {
                let tx = &t.collections.tx;
                match key {
                    Selector::All => tx.resolve_multi_matches(b"", l, ke),
                    Selector::Key(key) => tx.resolve_multi_matches(key.as_bytes(), l, ke),
                    Selector::Regex(r) => tx.resolve_regex(r, l, ke),
                }
            }
            Source::Persistent(collection, key) => {
                let binding = t.collections.persistent(*collection);
                let app = t.rules.properties.web_app_id();
                match key {
                    // Every variable of the record (`IP`, `&IP`).
                    Selector::All => t.stored(binding.resolve_names(None, app, l, ke)),
                    Selector::Key(key) => t.stored(binding.resolve(key.as_bytes(), app, l, ke)),
                    Selector::Regex(regex) => t.stored(binding.resolve_names(Some(regex), app, l, ke)),
                }
            }
            Source::Rule(selector) => rule::evaluate(selector, t, rule, l),
            Source::Env => env::evaluate(self, t, l),
            // The key is the variable's (empty) name.
            Source::XmlDocument => l.push(VariableValue::new(self.name().as_bytes(), b"[XML document tree]")),
            Source::XmlPath => xml::evaluate_xpath(self, t, rule, l),
            Source::Computed(c) => c.evaluate(self, t, l),
            Source::Exclusion(var) => var.evaluate(t, rule, l),
            Source::Count(var) => {
                let mut values = Vec::new();
                var.evaluate(t, rule, &mut values);
                l.push(VariableValue::new(self.full_name.as_bytes(), values.len().to_string().as_bytes()));
            }
        }
    }

    /// What the variable reads of `TX`, when it is `TX:key` or `&TX:key`
    /// (not the whole collection, nor a regular expression).
    pub(crate) fn tx_read(&self) -> Option<TxRead<'_>> {
        match &self.source {
            Source::Tx(Selector::Key(key)) => Some(TxRead::Value(key)),
            Source::Count(var) => match &var.source {
                Source::Tx(Selector::Key(key)) => Some(TxRead::Count(key)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether keys are excluded from the variable, or from the one it
    /// counts.
    pub(crate) fn has_key_exclusions(&self) -> bool {
        let counted = matches!(&self.source, Source::Count(var) if !var.key_exclusion.is_empty());
        counted || !self.key_exclusion.is_empty()
    }

    /// The selection regex, if this is a `COLLECTION:/regex/` variable.
    pub fn regex(&self) -> Option<&Regex> {
        match &self.source {
            Source::Multi(_, Selector::Regex(r))
            | Source::Names(_, Selector::Regex(r))
            | Source::Rule(Selector::Regex(r))
            | Source::Tx(Selector::Regex(r))
            | Source::Persistent(_, Selector::Regex(r)) => Some(r),
            _ => None,
        }
    }

    /// The variable `!var` excludes, if this is an exclusion.
    pub fn exclusion_base(&self) -> Option<&Variable> {
        match &self.source {
            Source::Exclusion(var) => Some(var),
            _ => None,
        }
    }

    /// Whether `var` is in the same collection (names ignore case).
    pub fn belongs_to_collection(&self, var: &Variable) -> bool {
        self.collection_name().eq_ignore_ascii_case(var.collection_name())
    }

    /// If `v` is an exclusion (`!ARGS:foo`), records its key (or regex) as
    /// excluded from this variable.
    pub fn adds_key_exclusion(&mut self, v: &Variable) -> Result<(), VariableError> {
        let Some(base) = v.exclusion_base() else {
            return Ok(());
        };
        let r = match base.regex() {
            None => KeyExclusion::string(v.name()),
            Some(re) => KeyExclusion::regex(re.pattern()).map_err(|e| VariableError::InvalidRegex(e.pattern))?,
        };
        self.key_exclusion.push(r);
        Ok(())
    }

    /// Whether `b` is the same target: the same collection and name.
    pub fn same_as(&self, b: &Variable) -> bool {
        self.full_name == b.full_name && self.collection_len == b.collection_len
    }

    /// Excludes `key` from this variable (test helper).
    #[cfg(test)]
    pub(crate) fn exclude(&mut self, key: KeyExclusion) {
        self.key_exclusion.push(key);
    }
}

/// The full names of `vars` joined by `|`.
pub fn variables_to_string<'a, I>(vars: I) -> String
where
    I: IntoIterator<Item = &'a Variable>,
{
    let mut joined = String::new();
    for v in vars {
        if !joined.is_empty() {
            joined.push('|');
        }
        joined.push_str(v.full_name());
    }
    joined
}
