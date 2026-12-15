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
use crate::phases::Phase;
use crate::rule::{Rule, TransformationResults};
use crate::rules_set::plan::Plan;
use crate::variables::variable::Variable;
use crate::variables::variable_value::VariableValue;
use modsecurity_transformations::Buffers;

pub(crate) use phase::run as run_phase;

/// Where rule evaluation is: skips, markers, `allow`, the chain being
/// evaluated, what a chain with `sanitizeMatchedBytes` matched, and
/// buffers reused from rule to rule.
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
    /// How many phases were evaluated.
    phases_evaluated: usize,
    /// They were not the first ones of [`Phase::EVALUATED`], each once.
    out_of_order: bool,
    /// The connector set a `TX` key the folded steps take as absent
    /// (`Transaction::set_tx_var`, `Plan::relies_on`).
    pub(crate) tx_set_before_rules: bool,
    /// Buffers reused by rule evaluation.
    scratch: EvalScratch<'a>,
}

impl EvalState<'_> {
    /// Counts `phase` as evaluated. Whether the transaction evaluates the
    /// phases in order so far, each once and none left out, `phase` being
    /// the last: what the folded steps of `plan` are for
    /// (`rules_set::plan`). The connection phase may be left out when it
    /// has no rule: its markers end no skip, as none is pending before it.
    pub(crate) fn evaluates_in_order(&mut self, phase: Phase, plan: &Plan) -> bool {
        let leaves_out_connection =
            self.phases_evaluated == 0 && phase != Phase::Connection && !plan.has_rules(Phase::Connection);
        let at = self.phases_evaluated + usize::from(leaves_out_connection);
        self.out_of_order |= Phase::EVALUATED.get(at) != Some(&phase);
        self.phases_evaluated = at + 1;
        !self.out_of_order && !self.tx_set_before_rules
    }
}

/// Buffers of the evaluation of a `SecRule` (`RuleRun::sec_rule`), kept in
/// the transaction so that evaluating a rule does not allocate them again.
#[derive(Default)]
struct EvalScratch<'a> {
    /// The rule's final list of variables.
    vars: Vec<&'a Variable>,
    /// The values of one variable.
    values: Vec<VariableValue>,
    /// The transformation results of one value.
    transformed: TransformationResults,
    /// The space the transformations write a new value into.
    buffers: Buffers,
}
