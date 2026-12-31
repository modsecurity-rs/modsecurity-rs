//! Rule evaluation: running the rules of a rule set against a
//! transaction. The rules (`crate::rule`, `crate::rule_set`) are what a
//! configuration says, built when it is loaded; this module runs them and
//! keeps where the run is in the transaction ([`EvalState`]).

mod actions;
mod chain;
pub(crate) mod phase;
mod sec_rule;

use std::sync::Arc;
use std::time::Duration;

use crate::rule_set::plan::Link;
use crate::variables::VariableValue;
use modsecurity_native::regex::Budget;
use modsecurity_transformations::Scratch;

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
    pub(crate) allow: Option<modsecurity_seclang::values::Allow>,
    /// The chain being evaluated: `RULE` looks in the rules before the one
    /// being evaluated for what that one does not say.
    pub(crate) chain: &'a [Link],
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
    /// The time left of `SecPcreTimeLimit` for the regular expressions of
    /// the rules; `None` without a limit.
    pub(crate) regex_time: Option<Budget>,
    /// Whether a search was not run, or not to its end, as no time was
    /// left.
    pub(crate) out_of_regex_time: bool,
    /// Whether that was reported: the transaction was denied for it, or the
    /// server log says it.
    pub(crate) regex_time_reported: bool,
    /// The memory of the values of a target and of a value being
    /// transformed: kept from rule to rule, not allocated again for each.
    values: Vec<VariableValue>,
    value: Vec<u8>,
    scratch: Scratch,
}

impl EvalState<'_> {
    /// The state of a new transaction, with the milliseconds its regular
    /// expressions may take (0: no limit).
    pub(crate) fn new(regex_time: u32) -> Self {
        let regex_time = (regex_time > 0).then(|| Budget::new(Duration::from_millis(regex_time.into())));
        EvalState { regex_time, ..Default::default() }
    }
}
