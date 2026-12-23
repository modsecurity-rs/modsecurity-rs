//! Running the actions of a rule, from the lists of its plan
//! ([`MatchActions`](crate::rules_set::plan::MatchActions)).

use std::sync::Arc;

use super::rule::RuleRun;
use crate::DebugSink;
use crate::actions::context::ActionContext;
use crate::actions::rule_action::RuleAction;
use crate::rule::{Stage, stage};
use crate::rules_set::properties::RuleEngine;

impl<'a> RuleRun<'_, 'a> {
    fn context(&mut self) -> ActionContext<'_, 'a, 'a> {
        ActionContext::new(self.t, self.rule, self.rm)
    }

    /// Runs the actions of a match of the rule, whatever becomes of its
    /// chain. The `setvar`s that set a score do not run when the chain's
    /// scores are removed (`SecRemoveScoreById`, `...ByTag`,
    /// `ctl:removeScoreById`); the chain's id is then recorded for the audit
    /// log.
    pub(super) fn run_actions_on_match(&mut self) {
        for a in &self.link.actions.on_match {
            if let RuleAction::SetVar(set_var) = &**a
                && set_var.sets_a_score()
                && self.removes_scores()
            {
                crate::ms_dbg!(
                    self.t,
                    9,
                    "Skipping score setvar `{}' due to SecRemoveScore directive.",
                    String::from_utf8_lossy(&set_var.key().text())
                );
                self.t.outcome.removed_scores.extend(self.rm.rule.id());
                continue;
            }
            if stage(a) < Stage::Tag {
                crate::ms_dbg!(self.t, 4, "Running [independent] (non-disruptive) action: {}", a.name());
            }
            a.evaluate(&mut self.context());
        }
    }

    /// Whether the scores of the chain are removed. (The rule of the message
    /// is the first one of the chain.)
    fn removes_scores(&self) -> bool {
        self.link.score_removed || self.t.ctl.removes_score_of_id(self.rm.rule.id())
    }

    /// Runs the actions of a rule whose chain matched.
    pub(super) fn run_actions_on_chain_match(&mut self) {
        for a in &self.link.actions.on_chain_match {
            self.run_action(a);
        }
    }

    /// Runs one action. A disruptive action (or `block`) runs only when
    /// the rule engine is `On`.
    fn run_action(&mut self, a: &'a Arc<RuleAction>) {
        // `block` is the disruptive action of SecDefaultAction.
        let stands_for = match **a {
            RuleAction::Block(_) => &self.link.actions.block[..],
            _ => std::slice::from_ref(a),
        };
        if a.is_disruptive_or_block() {
            if self.t.rule_engine() != RuleEngine::Enabled {
                crate::ms_dbg!(
                    self.t,
                    4,
                    "Not running any disruptive action (or block): {}. SecRuleEngine is not On.",
                    a.name()
                );
                // A challenge that would let the request through keeps the
                // rule from being logged, as when it runs.
                for a in stands_for {
                    if let RuleAction::Challenge(c) = &**a {
                        self.context().challenge_not_run(c.level());
                    }
                }
                return;
            }
            crate::ms_dbg!(self.t, 4, "Running (disruptive)     action: {}.", a.name());
            if matches!(**a, RuleAction::Block(_)) {
                crate::ms_dbg!(self.t, 8, "Marking request as disruptive.");
            }
        } else {
            match stage(a) {
                // The tags are for the message, and for the debug log.
                Stage::Tag if self.link.unreported && !self.t.debug_enabled(4) => return,
                Stage::Tag => crate::ms_dbg!(self.t, 4, "Running (non-disruptive) action: {}", a.name()),
                Stage::Severity | Stage::LogData | Stage::Msg => {}
                _ => crate::ms_dbg!(self.t, 9, "Running action: {}", a.name()),
            }
        }
        for a in stands_for {
            a.evaluate(&mut self.context());
        }
    }
}
