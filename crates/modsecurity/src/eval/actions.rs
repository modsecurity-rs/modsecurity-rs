//! Running the actions of a rule, from the lists of its plan
//! ([`MatchActions`](crate::rules_set::plan::MatchActions)).

use std::sync::Arc;

use super::chain::ChainRun;
use crate::actions::{self, RuleAction};
use crate::rule::{Stage, stage};
use crate::rules_set::plan::Link;
use crate::rules_set::properties::RuleEngine;

impl<'a> ChainRun<'_, 'a> {
    /// Runs the actions of a match of the rule, whatever becomes of its
    /// chain. The `setvar`s that set a score do not run when the chain's
    /// scores are removed (`SecRemoveScoreById`, `...ByTag`,
    /// `ctl:removeScoreById`); the chain's id is then recorded for the audit
    /// log.
    pub(super) fn run_actions_on_match(&mut self, link: &'a Link) {
        for a in &link.actions.on_match {
            if let RuleAction::SetVar(set_var) = &**a
                && set_var.sets_a_score()
                && self.removes_scores()
            {
                crate::debug_log!(
                    self.t,
                    9,
                    "Skipping score setvar `{}' due to SecRemoveScore directive.",
                    String::from_utf8_lossy(&set_var.key().text())
                );
                self.t.outcome.removed_scores.extend(self.rm.rule.id);
                continue;
            }
            if stage(a) < Stage::Tag {
                crate::debug_log!(self.t, 4, "Running [independent] (non-disruptive) action: {}", a.name());
            }
            a.run(self.t, &link.rule, &mut self.rm);
        }
    }

    /// Whether the scores of the chain are removed. (The rule of the message
    /// is the first one of the chain.)
    fn removes_scores(&self) -> bool {
        self.chain.score_removed || self.t.ctl.removes_score_of_id(self.rm.rule.id)
    }

    /// Runs the actions of a rule whose chain matched.
    pub(super) fn run_actions_on_chain_match(&mut self, link: &'a Link) {
        for a in &link.actions.on_chain_match {
            self.run_action(link, a);
        }
    }

    /// Runs one action. A disruptive action (or `block`) runs only when
    /// the rule engine is `On`.
    fn run_action(&mut self, link: &'a Link, a: &'a Arc<RuleAction>) {
        // `block` is the disruptive action of SecDefaultAction.
        let stands_for = match **a {
            RuleAction::Block => &link.actions.block[..],
            _ => std::slice::from_ref(a),
        };
        if a.is_disruptive_or_block() {
            if self.t.rule_engine() != RuleEngine::Enabled {
                crate::debug_log!(
                    self.t,
                    4,
                    "Not running any disruptive action (or block): {}. SecRuleEngine is not On.",
                    a.name()
                );
                // A challenge that would let the request through keeps the
                // rule from being logged, as when it runs.
                for a in stands_for {
                    if let RuleAction::Challenge(level) = **a {
                        actions::challenge_not_run(level, self.t, &mut self.rm);
                    }
                }
                return;
            }
            crate::debug_log!(self.t, 4, "Running (disruptive)     action: {}.", a.name());
            if matches!(**a, RuleAction::Block) {
                crate::debug_log!(self.t, 8, "Marking request as disruptive.");
            }
        } else {
            match stage(a) {
                Stage::Tag => crate::debug_log!(self.t, 4, "Running (non-disruptive) action: {}", a.name()),
                Stage::Severity | Stage::LogData | Stage::Msg => {}
                _ => crate::debug_log!(self.t, 9, "Running action: {}", a.name()),
            }
        }
        for a in stands_for {
            a.run(self.t, &link.rule, &mut self.rm);
        }
    }
}
