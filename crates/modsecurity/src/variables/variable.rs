//! SecRule targets and the resolution of variables by name.
//!
//! [`Variable`] is a SecRule target (`ARGS`, `TX:foo`, `&ARGS`,
//! `!ARGS:id`, ...). Every target is the same struct: its name and a
//! [`Source`] saying where the values come from.

use crate::collection::Persistent;
use crate::rule::Rule;
use crate::transaction::{Transaction, TransactionVariables};
use crate::variables::variable_value::VariableValue;
use crate::variables::{VariableName, computed, env, rule, xml};
use modsecurity_native::regex::Regex;
pub(crate) use modsecurity_variables::Selector;
use modsecurity_variables::{MultiVariable, SingleVariable};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Variable
// ---------------------------------------------------------------------------

type Vars = TransactionVariables;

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
    /// A value computed on evaluation (`TIME`, `DURATION`, ...): the
    /// variable of that name.
    Computed(VariableName),
    /// `&VAR`: the number of values of `VAR`.
    Count(Box<Variable>),
}

/// Whether `a` and `b` name the same target or key: `ARGS:password`,
/// `args:Password` and `ARGS:PASSWORD` are one (keys are looked up
/// ignoring case). Every way of excluding a target by its name compares
/// with this: `!ARGS:name` in a rule or in `SecRuleUpdateTarget...`, and
/// `ctl:ruleRemoveTargetBy...`.
pub(crate) fn same_name(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// A SecRule target: its name and where its values come from.
#[derive(Debug)]
pub struct Variable {
    /// `COLLECTION:name` (`ARGS:foo`), or the collection alone (`ARGS`).
    full_name: String,
    /// The length of the collection part of `full_name`.
    collection_len: usize,
    source: Source,
}

impl Variable {
    /// The variable `variable` (`ARGS`), or `variable:key` when it has a key
    /// (`ARGS:foo`).
    pub(crate) fn new(variable: VariableName, key: Option<&str>, source: Source) -> Self {
        let collection = variable.name();
        let full_name = match key {
            Some(key) => format!("{collection}:{key}"),
            None => collection.to_string(),
        };
        Variable { full_name, collection_len: collection.len(), source }
    }

    /// `&var`, named like `var`.
    pub fn count(var: Variable) -> Self {
        Variable {
            full_name: var.full_name.clone(),
            collection_len: var.collection_len,
            source: Source::Count(Box::new(var)),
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

    /// Resolves the variable for `t`, appending the values to `values`. `rule`
    /// is the rule being evaluated.
    pub fn evaluate(&self, t: &Transaction<'_>, rule: &Rule, values: &mut Vec<VariableValue>) {
        match &self.source {
            Source::Single(get) => get(&t.vars).evaluate_into(values),
            Source::Multi(get, selector) => get(&t.vars).select(selector, values),
            Source::Names(get, selector) => get(&t.vars).names().select(selector, values),
            Source::Tx(selector) => {
                let tx = &t.collections.tx;
                match selector {
                    Selector::All => tx.resolve_names(None, values),
                    Selector::Key(key) => tx.resolve(key.as_bytes(), values),
                    Selector::Regex(regex) => tx.resolve_names(Some(regex), values),
                }
            }
            Source::Persistent(collection, selector) => {
                let record = t.collections.persistent(*collection);
                t.stored(match selector {
                    Selector::All => record.resolve_names(None, values),
                    Selector::Key(key) => record.resolve(key.as_bytes(), values),
                    Selector::Regex(regex) => record.resolve_names(Some(regex), values),
                })
            }
            Source::Rule(selector) => rule::evaluate(selector, t, rule, values),
            Source::Env => env::evaluate(self, t, values),
            // The key is the variable's (empty) name.
            Source::XmlDocument => values.push(VariableValue::new(self.name().as_bytes(), b"[XML document tree]")),
            Source::XmlPath => xml::evaluate_xpath(self, t, rule, values),
            Source::Computed(name) => computed::evaluate(*name, self, t, values),
            Source::Count(var) => {
                let before = values.len();
                var.evaluate(t, rule, values);
                let count = values.drain(before..).len();
                values.push(VariableValue::new(self.full_name.as_bytes(), count.to_string().as_bytes()));
            }
        }
    }

    /// The selection regex, if this is a `COLLECTION:/regex/` variable.
    pub fn regex(&self) -> Option<&Arc<Regex>> {
        match &self.source {
            Source::Multi(_, Selector::Regex(r))
            | Source::Names(_, Selector::Regex(r))
            | Source::Rule(Selector::Regex(r))
            | Source::Tx(Selector::Regex(r))
            | Source::Persistent(_, Selector::Regex(r)) => Some(r),
            _ => None,
        }
    }

    /// The key of `v`, a value of this variable, as a rule names it: a
    /// value of a persistent collection has the key of the storage, with
    /// the record in it.
    fn key_of<'v>(&self, v: &'v VariableValue, t: &Transaction<'_>) -> &'v [u8] {
        match &self.source {
            Source::Persistent(collection, _) => t.collections.persistent(*collection).name_of(v.key()),
            _ => v.key(),
        }
    }

    /// Whether this variable, written after a `!`, excludes the entries of
    /// its collection with the key `key`: `!ARGS:foo` the ones of that
    /// name, `!ARGS:/regex/` the ones the expression matches, `!ARGS` none
    /// (it excludes the target `ARGS`, see [`Self::same_as`]).
    fn excludes_key(&self, key: &[u8]) -> bool {
        match self.regex() {
            Some(regex) => regex.is_match(key),
            None => self.full_name.len() > self.collection_len && same_name(self.name().as_bytes(), key),
        }
    }

    /// Whether `b` is the same target: the same collection and name. A
    /// name ignores case, as its values are looked up ([`same_name`]). A
    /// regular expression is the same when it is written the same (`\d` is
    /// not `\D`).
    pub fn same_as(&self, b: &Variable) -> bool {
        if self.collection_len != b.collection_len {
            return false;
        }
        if self.regex().is_some() || b.regex().is_some() {
            self.full_name == b.full_name
        } else {
            same_name(self.full_name.as_bytes(), b.full_name.as_bytes())
        }
    }
}

/// The targets a directive names (`SecRule` or `SecRuleUpdateTarget...`):
/// the variables to inspect, and the ones it excludes (`!ARGS:id`), each in
/// the order they are written.
#[derive(Debug, Default)]
pub struct Targets {
    pub inspected: Vec<Arc<Variable>>,
    pub excluded: Vec<Arc<Variable>>,
}

/// A target of a rule in its rule set: a variable to inspect, and what is
/// excluded from it.
#[derive(Debug)]
pub struct Target {
    pub variable: Arc<Variable>,
    /// The exclusions of its collection (`!ARGS:id`, for `ARGS`).
    excluded: Vec<Arc<Variable>>,
}

impl Target {
    /// The targets of a rule that all of `directives` name: what they
    /// inspect, in order, without what any of them excludes.
    pub fn of(directives: &[&Targets]) -> Vec<Target> {
        let excluded = || directives.iter().flat_map(|d| &d.excluded);
        let inspected = directives.iter().flat_map(|d| &d.inspected);
        inspected
            .filter(|variable| !excluded().any(|e| variable.same_as(e)))
            .map(|variable| {
                let of_collection = |e: &&Arc<Variable>| e.collection_name() == variable.collection_name();
                Target { variable: Arc::clone(variable), excluded: excluded().filter(of_collection).cloned().collect() }
            })
            .collect()
    }

    /// Appends the values of the target for `t` and the rule being
    /// evaluated to `values`, without the ones excluded from it.
    pub fn evaluate(&self, t: &Transaction<'_>, rule: &Rule, values: &mut Vec<VariableValue>) {
        self.variable.evaluate(t, rule, values);
        // The number of values (`&ARGS`) is of all of them.
        if self.excluded.is_empty() || matches!(self.variable.source, Source::Count(_)) {
            return;
        }
        values.retain(|v| {
            let key = self.variable.key_of(v, t);
            let excluded = self.excluded.iter().any(|e| e.excludes_key(key));
            if excluded {
                crate::ms_dbg!(t, 7, "Excluding key: {} from target value.", String::from_utf8_lossy(key));
            }
            !excluded
        });
    }
}
