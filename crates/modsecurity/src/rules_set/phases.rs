//! Phase-indexed rule storage and ordered rule-set merging.

use crate::phases::{NUMBER_OF_PHASES, Phase};
use crate::rules_set::entry::Entry;

#[derive(Debug, Default, Clone)]
pub struct RulesByPhase {
    /// One list per phase.
    rules_at_phase: [Vec<Entry>; NUMBER_OF_PHASES],
}

impl RulesByPhase {
    /// Adds the entry to its phase.
    pub fn insert(&mut self, entry: Entry) {
        self.rules_at_phase[entry.phase().index()].push(entry);
    }

    /// Merges `from` into `self` phase by phase, refusing duplicated
    /// ids (see [`Entry::unique_id`]). Returns the number of appended rules. On a duplicate
    /// the phases before it stay appended.
    pub fn append(&mut self, from: &RulesByPhase) -> Result<usize, String> {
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
        for (i, rules) in self.rules_at_phase.iter().enumerate() {
            println!("Phase: {} ({} rules)", i, rules.len());
            for rule in rules {
                println!("    Rule ID: {}--{:p}", rule.reference(), rule);
            }
        }
    }

    /// The rules of the phase with the index `phase`.
    pub(crate) fn at_index(&self, phase: usize) -> &[Entry] {
        &self.rules_at_phase[phase]
    }

    pub fn for_phase(&self, phase: Phase) -> &[Entry] {
        &self.rules_at_phase[phase.index()]
    }

    pub fn for_phase_mut(&mut self, phase: Phase) -> &mut [Entry] {
        &mut self.rules_at_phase[phase.index()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::driver::Driver;
    use std::sync::Arc;

    /// Whether two entries are the same rule (not a copy of it).
    fn same_rule(a: &Entry, b: &Entry) -> bool {
        matches!((a, b), (Entry::Rule(a), Entry::Rule(b)) if Arc::ptr_eq(a, b))
    }

    fn parse(text: &str) -> RulesByPhase {
        let mut driver = Driver::new();
        driver.parse(text, "merge-test").unwrap();
        driver.rules.by_phase
    }

    fn ids(phases: &RulesByPhase, phase: Phase) -> Vec<u64> {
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
        assert_eq!(ids(&to, Phase::RequestHeaders), [1]);
        assert_eq!(ids(&to, Phase::RequestBody), [2]);
        assert!(ids(&to, Phase::ResponseHeaders).is_empty());
        assert_eq!(ids(&from, Phase::RequestBody), [3, 2]);
        assert!(same_rule(&to.for_phase(Phase::RequestHeaders)[0], &from.for_phase(Phase::RequestHeaders)[0]));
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
        assert_eq!(ids(&to, Phase::RequestHeaders), [1, 2, 3]);
        for (appended, original) in
            to.for_phase(Phase::RequestHeaders)[1..].iter().zip(from.for_phase(Phase::RequestHeaders))
        {
            assert!(same_rule(appended, original));
        }
    }
}
