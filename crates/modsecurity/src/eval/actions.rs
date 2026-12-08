//! Running the actions of a rule (see [`Actions`](crate::rule::Actions)
//! for when each runs).

use std::sync::Arc;

use super::rule::RuleRun;
use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::actions::rule_action::RuleAction;
use crate::actions::set_var::Collection;
use crate::rule::{Stage, stage};
use crate::rules_set::analysis::Write;
use crate::rules_set::properties::RuleEngine;
use crate::transaction::Transaction;

/// Whether the disruptive actions of a rule (and `block`) run: only when
/// the rule engine is `On`.
fn disruptive_actions_run(t: &Transaction<'_>) -> bool {
    t.rule_engine() == RuleEngine::Enabled
}

/// What a rule that always matches does (`Step::Assign` of the plan),
/// without evaluating it: the writes of its `setvar`s to `TX`, its
/// `skipAfter` and its `skip` (`skip` steps), and with `pass`, what `pass`
/// does. The transaction is skipping nothing: the rule would run.
pub(super) fn assign(
    t: &mut Transaction<'_>,
    writes: &[Write],
    skip_after: Option<&Arc<str>>,
    skip: usize,
    pass: bool,
) {
    for write in writes {
        match &write.value {
            Some(value) => Collection::Tx.store(t, &write.key, value),
            None => Collection::Tx.remove(t, &write.key),
        }
    }
    t.eval.marker = skip_after.cloned();
    t.eval.skip_next = skip;
    if pass && disruptive_actions_run(t) {
        t.outcome.intervention.reset();
    }
}

impl<'a> RuleRun<'_, 'a> {
    fn context(&mut self) -> ActionContext<'_, 'a, 'a> {
        ActionContext::new(self.t, self.rule, self.rm)
    }

    /// Runs the actions that do not depend on the result of the chain, on
    /// every match of the rule: `setvar` (those of `SecDefaultAction`, the
    /// rule's own, then those of `SecRuleUpdateActionById`) and, for a
    /// `multiMatch` rule that is not a chain child, what describes the
    /// match in its message: `severity`, `logdata`, `msg` and `tag`, the
    /// rule's own that run (see [`Link::own_actions`]) and the ones of
    /// `SecRuleUpdateActionById`.
    ///
    /// [`Link::own_actions`]: crate::rules_set::plan::Link::own_actions
    pub(super) fn run_actions_on_match(&mut self) {
        let (rule, actions, link) = (self.rule, self.rule.actions(), self.link);
        for a in &link.default_set_vars {
            crate::ms_dbg!(self.t, 4, "Running [independent] (non-disruptive) action: {}", a.name());
            a.evaluate(&mut self.context());
        }
        for a in actions.set_vars() {
            crate::ms_dbg!(self.t, 4, "Running [independent] (non-disruptive) action: {}", a.name());
            a.evaluate(&mut self.context());
        }
        for a in &link.update_set_vars {
            crate::ms_dbg!(self.t, 4, "Running [independent] (non-disruptive) action: {}", a.name());
            a.evaluate(&mut self.context());
        }

        if rule.has_multi_match() && !rule.continues_chain() {
            let describing = |a: &&RuleAction| stage(a) < Stage::Other;
            for a in link.own_actions(rule).filter(describing) {
                a.evaluate(&mut self.context());
            }
            for a in actions.tags() {
                a.evaluate(&mut self.context());
            }
            for a in link.update_actions.iter().map(|a| &**a).filter(describing) {
                a.evaluate(&mut self.context());
            }
        }
    }

    /// Runs the actions of a rule whose chain matched, with what the rule
    /// set adds to them (the rule's `Link`): the `SecDefaultAction` ones,
    /// `tag`, the `SecRuleUpdateActionById` ones, then the rest in their
    /// order, but the ones a `SecRuleUpdateActionById` action replaces
    /// (the plan says which: `Link::own_actions`).
    pub(super) fn run_actions_on_chain_match(&mut self) {
        let (link, rule, actions) = (self.link, self.rule, self.rule.actions());
        for a in &link.default_actions {
            self.run_action(a, true);
        }

        for a in actions.tags() {
            crate::ms_dbg!(self.t, 4, "Running (non-disruptive) action: {}", a.name());
            a.evaluate(&mut self.context());
        }

        for a in &link.update_actions {
            self.run_action(a, false);
        }

        for a in link.own_actions(rule) {
            match stage(a) {
                // What the rule says about the match.
                Stage::Severity | Stage::LogData | Stage::Msg => a.evaluate(&mut self.context()),
                _ => self.run_action(a, false),
            }
        }
    }

    /// Runs one action. A disruptive action (or `block`) runs only when
    /// the rule engine is `On`, and one of `SecDefaultAction`
    /// (`default_context`) only when the rule has `block`.
    fn run_action(&mut self, a: &RuleAction, default_context: bool) {
        let t = &*self.t;
        if !a.is_disruptive() && !matches!(a, RuleAction::Block(_)) {
            crate::ms_dbg!(t, 9, "Running action: {}", a.name());
        } else if default_context && !self.rule.has_block() {
            crate::ms_dbg!(t, 4, "Ignoring action: {} (rule does not contain block)", a.name());
            return;
        } else if disruptive_actions_run(t) {
            crate::ms_dbg!(t, 4, "Running (disruptive)     action: {}.", a.name());
        } else {
            crate::ms_dbg!(
                t,
                4,
                "Not running any disruptive action (or block): {}. SecRuleEngine is not On.",
                a.name()
            );
            return;
        }

        let block_actions = &self.link.block_actions;
        let mut cx = self.context();
        match a {
            // `block` is the disruptive action of SecDefaultAction.
            RuleAction::Block(_) => {
                crate::ms_dbg!(cx, 8, "Marking request as disruptive.");
                for a in block_actions {
                    a.evaluate(&mut cx);
                }
            }
            a => a.evaluate(&mut cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::instance::ModSecurity;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    /// The debug log names an action as the reference manual spells it,
    /// however the rule does.
    #[test]
    fn the_log_names_an_action_by_its_canonical_name() {
        let (mut rules, log) = rules_with_log();
        let conf = "SecRuleEngine On\n\
            SecRule REQUEST_URI \"@contains a\" \"id:1,phase:1,DENY,Status:403,SKIPAFTER:END,AuditLog,ctl:requestBodyAccess=Off\"\n";
        rules.load(conf).unwrap();
        let ms = ModSecurity::new();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
        t.process_uri(b"/a", b"GET", b"1.1");
        t.process_request_headers();
        let text = log.text();
        for line in [
            "Running (disruptive)     action: deny.",
            "Running action: status",
            "Running action: skipAfter",
            "Running action: auditlog",
            "Running action: ctl",
        ] {
            assert!(text.contains(line), "{line}\n{text}");
        }
    }
}
