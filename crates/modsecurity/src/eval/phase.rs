//! The rules of one phase: which run, and what stops them.

use crate::rule::Rule;
use crate::rule_set::plan::Step;
use crate::transaction::Transaction;
use modsecurity_seclang::values::Allow;
use modsecurity_seclang::values::Phase;

/// Runs the rules of `phase`, honouring `allow`, `skip`, `skipAfter`,
/// the rule removals and a disruptive intervention.
pub(crate) fn run(phase: Phase, t: &mut Transaction<'_>) {
    let steps = t.rules.plan().for_phase(phase);
    crate::debug_log!(t, 9, "This phase consists of {} rule(s).", steps.len());

    let allowed = match t.eval.allow {
        Some(Allow::FromNowOn) => phase != Phase::Logging,
        Some(Allow::Request) => phase <= Phase::RequestBody,
        Some(Allow::Phase) | None => false,
    };
    if allowed {
        crate::debug_log!(
            t,
            9,
            "Skipping all rules evaluation on this phase as request through the utilization of an `allow' action."
        );
        return;
    }
    t.eval.allow = None;

    for step in steps {
        match step {
            Step::Marker { name } => {
                // The marker the transaction is skipping to ends the skip
                // (not written to the debug log).
                if t.eval.marker.as_deref() == Some(name.as_str()) {
                    t.eval.marker = None;
                }
            }
            Step::Removed { rule, by } => {
                if !skips(t, rule) {
                    crate::debug_log!(
                        t,
                        9,
                        "Skipped rule id '{}'. Removed by {} directive.",
                        rule.reference(),
                        by.directive()
                    );
                }
            }
            Step::Chain(chain) => {
                if skips(t, chain.first()) || removed_by_ctl(t, chain.first()) {
                    continue;
                }
                super::chain::run(chain, t);
                crate::debug_log!(t, 9, "Matched vars cleaned.");
                t.vars.clear_matches();

                if t.eval.out_of_regex_time {
                    t.out_of_regex_time(phase, chain.first());
                }
                if t.outcome.intervention.is_disruptive() {
                    crate::debug_log!(t, 8, "Skipping this phase as this request was already intercepted.");
                    break;
                }
            }
        }
    }

    // A `skipAfter` whose marker does not follow its rule skips the rest
    // of its phase, and not the rules of the next phases up to a marker
    // of that name there. Such a rule set still loads: nginx loads the
    // rules of a location before merging those of the server, where the
    // marker may be.
    if let Some(name) = t.eval.marker.take() {
        crate::debug_log!(
            t,
            4,
            "skipAfter: no SecMarker '{}' after the rule in its phase; the skip ends with that phase.",
            name
        );
    }

    // `skip` counts the rules of its phase: what it did not use up ends
    // here, instead of skipping the first rules of the next phase.
    if t.eval.skip_next > 0 {
        crate::debug_log!(t, 9, "The skip of {} more rule(s) ends with this phase.", t.eval.skip_next);
        t.eval.skip_next = 0;
    }
}

/// Whether the transaction skips `rule` (`skipAfter`, `skip`, which counts
/// it, or `allow`); the debug log says why.
fn skips(t: &mut Transaction<'_>, rule: &Rule) -> bool {
    if let Some(marker) = &t.eval.marker {
        crate::debug_log!(t, 9, "Skipped rule id '{}' due to a SecMarker: {}", rule.reference(), marker);
    } else if t.eval.skip_next > 0 {
        t.eval.skip_next -= 1;
        crate::debug_log!(
            t,
            9,
            "Skipped rule id '{}' due to a `skip' action. Still {} to be skipped.",
            rule.reference(),
            t.eval.skip_next
        );
    } else if t.eval.allow.is_some() {
        // Sic: "trough". The regression test action-allow.json looks for
        // this text in the debug log.
        crate::debug_log!(
            t,
            9,
            "Skipped rule id '{}' as request trough the utilization of an `allow' action.",
            rule.reference()
        );
    } else {
        return false;
    }
    true
}

/// Whether a `ctl` action removed `rule` from this transaction; the debug
/// log says which.
fn removed_by_ctl(t: &Transaction<'_>, rule: &Rule) -> bool {
    if t.ctl.removes_rule_by_tag(rule, t) {
        crate::debug_log!(t, 9, "Skipped rule id '{}'. Skipped due to a ruleRemoveByTag action.", rule.reference());
    } else if t.ctl.removes_rule_id(rule.id) {
        // A rule of any kind, as `SecRuleRemoveById` removes them; the
        // rules of a chain go with its first one.
        crate::debug_log!(t, 9, "Rule id: {} was skipped due to a ruleRemoveById action...", rule.logged_id());
    } else {
        return false;
    }
    true
}
