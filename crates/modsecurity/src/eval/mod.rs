//! Rule evaluation: running the rules of a rule set against a
//! transaction. The rules (`crate::rule`, `crate::rules_set`) are what a
//! configuration says, built when it is loaded; this module runs them and
//! keeps where the run is in the transaction ([`EvalState`]).

mod actions;
mod phase;
mod rule;
mod sec_rule;

use std::sync::Arc;

use crate::actions::disruptive::allow::AllowType;
use crate::rule::Rule;
use crate::variables::variable_value::VariableValue;
use modsecurity_transformations::Buffers;

pub(crate) use phase::run as run_phase;

/// Where rule evaluation is: skips, markers, `allow`, the chain being
/// evaluated, and what a chain with `sanitizeMatchedBytes` matched.
#[derive(Default)]
pub(crate) struct EvalState<'a> {
    /// Rules still to be skipped because of a `skip` action.
    pub(crate) skip_next: usize,
    /// The `SecMarker` being skipped to (by `skipAfter`).
    pub(crate) marker: Option<Arc<str>>,
    /// Set by a matching `allow` action, until the rules it covers are
    /// skipped.
    pub(crate) allow_type: Option<AllowType>,
    /// Chain ancestors of the rule being evaluated, innermost last (a
    /// rule has no pointer to its parent).
    pub(crate) chained_rule_parents: Vec<&'a Rule>,
    /// While a rule of a chain with `sanitizeMatchedBytes` runs: where its
    /// operator matched in the value it was given, as the operator
    /// reported it.
    pub(crate) match_ranges: Option<Vec<std::ops::Range<usize>>>,
    /// What the rules of such a chain matched: the bytes, by variable
    /// (`ARGS:a`). Emptied when the next such chain starts.
    pub(crate) matched_bytes: Vec<(Vec<u8>, Vec<u8>)>,
    /// Set while a rule's `msg` or `logdata` is expanded as the value of
    /// `RULE:msg` or `RULE:logdata`: inside it, those two give nothing, so
    /// that `msg:'%{rule.msg}'` does not expand itself without end.
    pub(crate) expanding_rule_text: std::cell::Cell<bool>,
    /// The memory of the values of a target and of a value being
    /// transformed: kept from rule to rule, not allocated again for each.
    values: Vec<VariableValue>,
    value: Vec<u8>,
    buffers: Buffers,
}
