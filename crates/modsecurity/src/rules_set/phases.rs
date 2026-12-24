//! Phase-indexed rule storage and ordered rule-set merging.

use crate::rule::Chain;
use crate::rules_set::entry::Entry;
use modsecurity_seclang::values::Phase;

#[derive(Debug, Default)]
pub struct RulesByPhase {
    /// One list per phase.
    rules_at_phase: [Vec<Entry>; Phase::ALL.len()],
}

impl RulesByPhase {
    /// Adds the entry to `phase`.
    pub fn insert(&mut self, phase: Phase, entry: Entry) {
        self.rules_at_phase[phase.index()].push(entry);
    }

    /// Appends the rules of `from`, phase by phase. Returns their number.
    /// When one of them has the id of a rule here (see
    /// [`Entry::unique_id`]), nothing is appended.
    pub fn append(&mut self, from: &RulesByPhase) -> Result<usize, String> {
        let mut ids: Vec<u64> = self.rules_at_phase.iter().flatten().filter_map(|r| r.unique_id()).collect();
        ids.sort();
        let added = from.rules_at_phase.iter().flatten();
        if let Some(id) = added.filter_map(|r| r.unique_id()).find(|id| ids.binary_search(id).is_ok()) {
            return Err(format!("Rule id: {} is duplicated\n", id));
        }
        for (to, from) in self.rules_at_phase.iter_mut().zip(&from.rules_at_phase) {
            to.extend(from.iter().cloned());
        }
        Ok(from.rules_at_phase.iter().map(Vec::len).sum())
    }

    pub fn dump(&self) {
        for (i, rules) in self.rules_at_phase.iter().enumerate() {
            println!("Phase: {} ({} rules)", i, rules.len());
            for rule in rules {
                println!("    Rule ID: {}--{:p}", rule.reference(), rule);
            }
        }
    }

    pub fn for_phase(&self, phase: Phase) -> &[Entry] {
        &self.rules_at_phase[phase.index()]
    }

    /// The chain at `index` of `phase`.
    pub fn chain_mut(&mut self, phase: Phase, index: usize) -> Option<&mut Chain> {
        match self.rules_at_phase[phase.index()].get_mut(index)? {
            Entry::Chain(chain) => Some(chain),
            Entry::Marker(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::driver::Driver;
    use std::sync::Arc;

    /// Whether two entries are the same rule (not a copy of it).
    fn same_rule(a: &Entry, b: &Entry) -> bool {
        matches!((a, b), (Entry::Chain(a), Entry::Chain(b)) if Arc::ptr_eq(a.first(), b.first()))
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
    fn a_duplicated_id_appends_nothing() {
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
        assert!(ids(&to, Phase::RequestHeaders).is_empty());
        assert_eq!(ids(&to, Phase::RequestBody), [2]);
        assert!(ids(&to, Phase::ResponseHeaders).is_empty());
        assert_eq!(ids(&from, Phase::RequestBody), [3, 2]);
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
