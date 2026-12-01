//! Phase-indexed rule storage and ordered rule-set merging.

use std::sync::Arc;

use crate::phases::{NUMBER_OF_PHASES, Phases};
use crate::rules_set::entry::Entry;

#[derive(Debug, Default, Clone)]
pub struct RulesSetPhases {
    /// One list per phase, plus an eighth that stays empty (`dump` prints
    /// it too).
    rules_at_phase: [Vec<Arc<Entry>>; NUMBER_OF_PHASES + 1],
}

impl RulesSetPhases {
    /// Adds the rule to its phase.
    pub fn insert(&mut self, rule: Arc<Entry>) {
        self.rules_at_phase[rule.phase().index()].push(rule);
    }

    /// Merges `from` into `self` phase by phase, refusing duplicated
    /// ids (see [`Entry::unique_id`]). Returns the number of appended rules. On a duplicate
    /// the phases before it stay appended.
    pub fn append(&mut self, from: &RulesSetPhases) -> Result<usize, String> {
        let mut ids: Vec<u64> = self.rules_at_phase.iter().flatten().filter_map(|r| r.unique_id()).collect();
        ids.sort();
        let mut amount_of_rules = 0;
        for (to, from) in self.rules_at_phase.iter_mut().zip(&from.rules_at_phase) {
            // Check the entire phase before appending any of it. Keep the
            // original destination ids throughout the merge: source ids are
            // not added to this list as earlier phases are appended.
            if let Some(id) = from.iter().filter_map(|r| r.unique_id()).find(|id| ids.binary_search(id).is_ok()) {
                return Err(format!("Rule id: {} is duplicated\n", id));
            }
            to.extend(from.iter().cloned());
            amount_of_rules += from.len();
        }
        Ok(amount_of_rules)
    }

    pub fn dump(&self) {
        // Every list is printed, the one at index `NUMBER_OF_PHASES` included.
        for (i, rules) in self.rules_at_phase.iter().enumerate() {
            println!("Phase: {} ({} rules)", i, rules.len());
            for rule in rules {
                println!("    Rule ID: {}--{:p}", rule.reference(), Arc::as_ptr(rule));
            }
        }
    }

    /// The rules of the phase with the index `phase`.
    pub(crate) fn at_index(&self, phase: usize) -> &[Arc<Entry>] {
        &self.rules_at_phase[phase]
    }

    pub fn for_phase(&self, phase: Phases) -> &[Arc<Entry>] {
        &self.rules_at_phase[phase.index()]
    }

    pub fn for_phase_mut(&mut self, phase: Phases) -> &mut [Arc<Entry>] {
        &mut self.rules_at_phase[phase.index()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::driver::Driver;

    fn parse(text: &str) -> RulesSetPhases {
        let mut driver = Driver::new();
        assert!(driver.parse(text, "merge-test"), "{}", driver.rules.properties.parser_error);
        driver.rules.rules_set_phases
    }

    fn ids(phases: &RulesSetPhases, phase: Phases) -> Vec<u64> {
        phases.for_phase(phase).iter().filter_map(|r| r.unique_id()).collect()
    }

    #[test]
    fn merge_failure_keeps_only_complete_earlier_phases() {
        let mut to = parse(r#"SecRule ARGS "@rx x" "id:2,phase:2,pass""#);
        let from = parse(
            r#"
            SecRule ARGS "@rx x" "id:1,phase:1,pass"
            SecRule ARGS "@rx x" "id:3,phase:2,pass"
            SecRule ARGS "@rx x" "id:2,phase:2,pass"
            SecRule ARGS "@rx x" "id:4,phase:3,pass"
        "#,
        );
        assert_eq!(to.append(&from), Err("Rule id: 2 is duplicated\n".into()));
        assert_eq!(ids(&to, Phases::RequestHeaders), [1]);
        assert_eq!(ids(&to, Phases::RequestBody), [2]);
        assert!(ids(&to, Phases::ResponseHeaders).is_empty());
        assert_eq!(ids(&from, Phases::RequestBody), [3, 2]);
        assert!(Arc::ptr_eq(&to.for_phase(Phases::RequestHeaders)[0], &from.for_phase(Phases::RequestHeaders)[0]));
    }

    #[test]
    fn merge_appends_in_order_and_only_checks_operator_rule_ids() {
        let mut to = parse(r#"SecRule ARGS "@rx x" "id:1,phase:1,pass""#);
        let from = parse(
            r#"
            SecAction "id:1,phase:1,pass"
            SecRule ARGS "@rx x" "id:2,phase:1,pass"
            SecRule ARGS "@rx x" "id:3,phase:1,pass"
        "#,
        );
        assert_eq!(to.append(&from), Ok(3));
        assert_eq!(ids(&to, Phases::RequestHeaders), [1, 2, 3]);
        for (appended, original) in
            to.for_phase(Phases::RequestHeaders)[1..].iter().zip(from.for_phase(Phases::RequestHeaders))
        {
            assert!(Arc::ptr_eq(appended, original));
        }
    }
}
