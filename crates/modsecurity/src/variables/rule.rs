//! The `RULE` variable (`RULE:id`, `RULE:rev`, `RULE:severity`,
//! `RULE:logdata` and `RULE:msg`): properties of the rule being evaluated.
//! Inside a chain, a property the rule does not set is looked up in
//! the rules of the chain before it, the nearest first.

use crate::rule::Rule;
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;
use crate::variables::VariableOrigin;
use crate::variables::VariableValue;
use crate::variables::variable::Selector;

/// The properties in the order `RULE` lists them.
const PROPERTIES: [&str; 5] = ["id", "rev", "severity", "logdata", "msg"];

/// What `get` gives for `rule`, or for the nearest rule before it in the
/// chain being evaluated that has it.
fn find_in_chain<'r, T>(t: &'r Transaction<'_>, rule: &'r Rule, get: impl Fn(&'r Rule) -> Option<T>) -> Option<T> {
    let chain = t.eval.chain;
    // A rule that is not being evaluated (`ctl:ruleRemoveByTag` expands the
    // tags of one) has none before it.
    let at = chain.iter().position(|link| std::ptr::eq(&*link.rule, rule)).unwrap_or(0);
    let before = chain[..at].iter().rev().map(|link| &*link.rule);
    std::iter::once(rule).chain(before).find_map(get)
}

/// The value of `RULE:name`: that of the rule or of the nearest one
/// before it in the chain that has one; `logdata` and `msg` expanded.
fn property(name: &str, t: &Transaction<'_>, rule: &Rule) -> Option<Vec<u8>> {
    // The macros of `msg` and `logdata` may name `RULE:msg` and
    // `RULE:logdata`: those are expanded once, and give nothing inside.
    let expanded = |text: fn(&Rule) -> Option<&RunTimeString>| {
        let (r, text) = find_in_chain(t, rule, |r| Some((r, text(r)?)))?;
        if t.eval.expanding_rule_text.replace(true) {
            return None;
        }
        let expanded = text.expand_in_rule(t, r).into_owned();
        t.eval.expanding_rule_text.set(false);
        Some(expanded)
    };
    match name {
        "id" => find_in_chain(t, rule, |r| r.id).map(|id| id.to_string().into_bytes()),
        "rev" => find_in_chain(t, rule, |r| Some(r.metadata.rev.as_bytes()).filter(|rev| !rev.is_empty()))
            .map(<[u8]>::to_vec),
        "severity" => {
            find_in_chain(t, rule, |r| r.actions.severity()).map(|severity| severity.to_string().into_bytes())
        }
        "logdata" => expanded(|r| r.actions.log_data()),
        "msg" => expanded(|r| r.actions.msg()),
        _ => None,
    }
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
