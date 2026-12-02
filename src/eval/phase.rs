//! The rules of one phase: which run, and what stops them.

use crate::actions::disruptive::allow::AllowType;
use crate::phases::Phase;
use crate::rules_set::RulesSet;
use crate::rules_set::plan::Step;
use crate::transaction::Transaction;

/// Runs the rules of `phase`, honouring `allow`, `skip`, `skipAfter`,
/// the rule removals and a disruptive intervention. With `folded`, it
/// follows the folded steps of the phase, when the plan has some (the
/// caller says when it may: `Transaction::evaluate_phase`).
pub(crate) fn run<'a>(rules: &'a RulesSet, phase: Phase, folded: bool, t: &mut Transaction<'a>) {
    crate::ms_dbg!(t, 9, "This phase consists of {} rule(s).", rules.by_phase.for_phase(phase).len());

    if t.eval.allow_type == Some(AllowType::FromNowOn) && phase != Phase::Logging {
        crate::ms_dbg!(
            t,
            9,
            "Skipping all rules evaluation on this phase as request through the utilization of an `allow' action."
        );
        return;
    }
    if t.eval.allow_type == Some(AllowType::Request) && phase <= Phase::RequestBody {
        crate::ms_dbg!(
            t,
            9,
            "Skipping all rules evaluation on this phase as request through the utilization of an `allow' action."
        );
        return;
    }
    t.eval.allow_type = None;

    let plan = rules.plan();
    let folded = if folded { plan.folded(phase) } else { None };
    for step in folded.unwrap_or(plan.for_phase(phase)) {
        let (rule, chain, removed) = match step {
            Step::Marker { name } => {
                // The marker the transaction is skipping to ends the skip
                // (not written to the debug log).
                if t.eval.marker.as_deref() == Some(name.as_str()) {
                    t.eval.marker = None;
                }
                continue;
            }
            Step::Rule { rule, chain } => (rule.rule(), &chain[..], None),
            Step::Removed { rule, by } => (rule.rule(), &[][..], Some(*by)),
            Step::Assign { rule, .. } => (rule.rule(), &[][..], None),
        };

        if let Some(marker) = &t.eval.marker {
            crate::ms_dbg!(t, 9, "Skipped rule id '{}' due to a SecMarker: {}", rule.reference(), marker);
        } else if t.eval.skip_next > 0 {
            t.eval.skip_next -= 1;
            crate::ms_dbg!(
                t,
                9,
                "Skipped rule id '{}' due to a `skip' action. Still {} to be skipped.",
                rule.reference(),
                t.eval.skip_next
            );
        } else if t.eval.allow_type.is_some() {
            // Sic: "trough". The regression test action-allow.json
            // looks for this text in the debug log.
            crate::ms_dbg!(
                t,
                9,
                "Skipped rule id '{}' as request trough the utilization of an `allow' action.",
                rule.reference()
            );
        } else if let Some(by) = removed {
            crate::ms_dbg!(t, 9, "Skipped rule id '{}'. Removed by {} directive.", rule.reference(), by.directive());
        } else if t.ctl.removes_rule_by_tag(rule, t) {
            crate::ms_dbg!(t, 9, "Skipped rule id '{}'. Skipped due to a ruleRemoveByTag action.", rule.reference());
        } else if t.ctl.removes_rule_id(rule.id()) {
            // A rule of any kind, as `SecRuleRemoveById` removes them; the
            // rules of a chain go with its first one.
            crate::ms_dbg!(t, 9, "Rule id: {} was skipped due to a ruleRemoveById action...", rule.logged_id());
        } else if let Step::Assign { writes, skip_after, skip, pass, .. } = step {
            // The rule would run here, and it always matches. (The folded
            // steps are followed in a phase that started without an
            // intervention, and this makes none: the phase goes on.)
            super::actions::assign(t, writes, skip_after.as_deref(), *skip, *pass);
        } else {
            super::rule::run(rule, chain, t);
            crate::ms_dbg!(t, 9, "Matched vars cleaned.");
            t.vars.clear_matches();

            if t.outcome.intervention.is_disruptive() {
                crate::ms_dbg!(t, 8, "Skipping this phase as this request was already intercepted.");
                break;
            }
        }
    }

    // A `skipAfter` whose marker is in no phase list (every marker is in
    // all of them) ends with its phase instead of skipping every later
    // rule. Such a rule set still loads: nginx loads the rules of a
    // location before merging those of the server, where the marker
    // may be.
    if let Some(name) = t.eval.marker.clone() {
        let known =
            plan.for_phase(phase).iter().any(|step| matches!(step, Step::Marker { name: marker } if *marker == *name));
        if !known {
            crate::ms_dbg!(t, 9, "No SecMarker named '{}': the skip ends with this phase.", name);
            t.eval.marker = None;
        }
    }

    // `skip` counts the rules of its phase: what it did not use up ends
    // here, instead of skipping the first rules of the next phase.
    if t.eval.skip_next > 0 {
        crate::ms_dbg!(t, 9, "The skip of {} more rule(s) ends with this phase.", t.eval.skip_next);
        t.eval.skip_next = 0;
    }
}
