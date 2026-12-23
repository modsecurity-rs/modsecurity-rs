//! The `RULE` variable (`RULE:id`, `RULE:rev`, `RULE:severity`,
//! `RULE:logdata` and `RULE:msg`): properties of the rule being evaluated.
//! Inside a chain, a property the rule does not set is looked up in its
//! chain parents. A rule has no pointer to its parent: the ancestors of
//! the rule being evaluated are in the transaction
//! (`eval.chained_rule_parents`).

use crate::rule::Rule;
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;
use crate::variables::variable::Selector;
use crate::variables::variable_origin::VariableOrigin;
use crate::variables::variable_value::VariableValue;

/// The properties in the order `RULE` lists them.
const PROPERTIES: [&str; 5] = ["id", "rev", "severity", "logdata", "msg"];

/// The rule of the chain whose chained child is `r`, if `r` is being
/// evaluated as part of a chain.
fn chained_rule_parent<'r>(t: &'r Transaction<'_>, r: &Rule) -> Option<&'r Rule> {
    t.eval.chained_rule_parents.iter().rev().find(|p| p.next_in_chain().is_some_and(|c| std::ptr::eq(c, r))).copied()
}

/// Walks from `rule` up the chain parents and returns what `get` gives
/// for the first rule that has it.
fn find_in_chain<'r, T>(t: &'r Transaction<'_>, rule: &'r Rule, get: impl Fn(&'r Rule) -> Option<T>) -> Option<T> {
    std::iter::successors(Some(rule), |r| chained_rule_parent(t, r)).find_map(get)
}

/// The value of `RULE:name`: that of the rule or of the nearest chain
/// parent that has one; `logdata` and `msg` expanded.
fn property(name: &str, t: &Transaction<'_>, rule: &Rule) -> Option<Vec<u8>> {
    let expanded = |text: fn(&Rule) -> Option<&RunTimeString>| {
        let (r, text) = find_in_chain(t, rule, |r| Some((r, text(r)?)))?;
        expand_rule_text(t, || text.expand_in_rule(t, r).into_owned())
    };
    match name {
        "id" => find_in_chain(t, rule, Rule::id).map(|id| id.to_string().into_bytes()),
        "rev" => find_in_chain(t, rule, |r| Some(r.metadata().rev.as_bytes()).filter(|rev| !rev.is_empty()))
            .map(<[u8]>::to_vec),
        "severity" => find_in_chain(t, rule, Rule::severity).map(|severity| severity.to_string().into_bytes()),
        "logdata" => expanded(|r| r.actions().log_data()),
        "msg" => expanded(|r| r.actions().msg()),
        _ => None,
    }
}

/// `expand()`, a rule's `msg` or `logdata` expanded, unless one of them is
/// being expanded already: their macros may name `RULE:msg` and
/// `RULE:logdata`, which are expanded once, and give nothing inside.
fn expand_rule_text(t: &Transaction<'_>, expand: impl FnOnce() -> Vec<u8>) -> Option<Vec<u8>> {
    if t.eval.expanding_rule_text.replace(true) {
        return None;
    }
    let text = expand();
    t.eval.expanding_rule_text.set(false);
    Some(text)
}

/// `RULE` (all the properties), `RULE:name` (compared case sensitively)
/// or `RULE:/regex/` (the first property whose name the regex matches).
/// Each value has an empty origin.
pub(crate) fn evaluate(selector: &Selector, t: &Transaction<'_>, rule: &Rule, values: &mut Vec<VariableValue>) {
    let selected = |name: &&&str| match selector {
        Selector::All => true,
        Selector::Key(key) => key == **name,
        Selector::Regex(regex) => regex.is_match(name.as_bytes()),
    };
    let take = if matches!(selector, Selector::All) { PROPERTIES.len() } else { 1 };
    for name in PROPERTIES.iter().filter(selected).take(take) {
        if let Some(value) = property(name, t, rule) {
            let mut var = VariableValue::with_collection(b"RULE", name.as_bytes(), &value);
            var.add_origin(VariableOrigin::default());
            values.push(var);
        }
    }
}
