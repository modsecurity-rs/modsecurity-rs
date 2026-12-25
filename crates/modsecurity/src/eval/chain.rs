//! A chain of rules being evaluated: [`ChainRun`]. A rule alone is a chain
//! of one.

use crate::intervention::InterventionLog;
use crate::rule::RuleKind;
use crate::rule_message::RuleMessage;
use crate::rule_set::plan::{ChainPlan, Link};
use crate::transaction::Transaction;
use std::cmp::Ordering;

/// The messages kept and logged for one `multiMatch` rule in a
/// transaction; one more says that further matches are not logged.
const MULTI_MATCH_MESSAGES: usize = 100;

/// Evaluates the rules of `chain`, until one does not match. When all of
/// them did, runs their actions, those of the first rule (with the
/// disruptive one) last, and logs the message.
pub(super) fn run<'a>(chain: &'a ChainPlan, t: &mut Transaction<'a>) {
    t.eval.chain = &chain.links;
    let mut run = ChainRun { chain, rm: RuleMessage::new(chain.first()), t };
    if !run.matches() {
        return;
    }
    for link in chain.links.iter().rev() {
        run.run_actions_on_chain_match(link);
    }
    run.log_chain();
}

/// The evaluation of a chain: its plan, the transaction, and the message
/// all of its rules write to, which is the one of the first rule.
pub(super) struct ChainRun<'r, 'a> {
    pub(super) chain: &'a ChainPlan,
    pub(super) t: &'r mut Transaction<'a>,
    pub(super) rm: RuleMessage<'a>,
}

impl<'a> ChainRun<'_, 'a> {
    /// Whether every rule matches. Each runs its actions of a match when it
    /// does, whatever becomes of the rules after it.
    fn matches(&mut self) -> bool {
        let links = &self.chain.links;
        for (i, link) in links.iter().enumerate() {
            if i > 0 {
                crate::debug_log!(self.t, 4, "Executing chained rule.");
            }
            if !self.rule_matches(link) {
                return false;
            }
        }
        if links.last().is_some_and(|link| link.rule.is_continued) {
            crate::debug_log!(self.t, 4, "Rule is marked as chained but there isn't a subsequent rule.");
            return false;
        }
        true
    }

    /// Whether the rule of `link` matches.
    fn rule_matches(&mut self, link: &'a Link) -> bool {
        match &link.rule.kind {
            RuleKind::SecRule(rule) => self.sec_rule(link, rule),
            RuleKind::SecAction => {
                crate::debug_log!(self.t, 4, "(Rule: {}) Executing unconditional rule...", link.rule.logged_id());
                self.run_actions_on_match(link);
                true
            }
            // It matches when the script's `main` returns a text that is
            // not empty (or a number). It keeps the matched values of the
            // rule before it.
            RuleKind::SecRuleScript(script) => {
                crate::debug_log!(self.t, 4, " Executing script: {}.", script.name());
                let matched = script.run(self.t, None);
                if matched {
                    self.run_actions_on_match(link);
                }
                matched
            }
        }
    }

    /// Reports a match of a `multiMatch` rule, which has a message for each.
    ///
    /// The client chooses how many values match, so the messages are
    /// bounded; the other actions of the rule run for every match.
    pub(super) fn log_match(&mut self) {
        if !self.is_reported() {
            return;
        }
        // The messages of this chain are the last ones kept.
        let kept = self.t.outcome.rule_messages.iter().rev().take(MULTI_MATCH_MESSAGES + 1);
        match kept.take_while(|m| std::ptr::eq(m.rule, self.rm.rule)).count().cmp(&MULTI_MATCH_MESSAGES) {
            Ordering::Less => keep(self.t, self.rm.clone()),
            Ordering::Equal => keep(self.t, self.rm.further_matches_not_logged(MULTI_MATCH_MESSAGES)),
            Ordering::Greater => {}
        }
        // The next match of the rule starts a message of its own.
        self.rm.start_next_match();
    }

    /// Reports the message of the chain, which matched: all of its actions
    /// have run, so the message is complete, and what they said about the
    /// logs is final.
    fn log_chain(self) {
        let rule = self.rm.rule;
        // The line of a rule that interrupts is the log of the
        // intervention, which the caller of the transaction writes. With
        // `nolog` the intervention is handed out with an empty log.
        if self.rm.is_disruptive {
            let log = if self.rm.server_logged() {
                let (before_code, after_code) = self.rm.log_around_code(self.t);
                InterventionLog::RuleMessage { before_code, after_code }
            } else {
                InterventionLog::None
            };
            self.t.outcome.intervention.set_log(log);
        }
        // `multiMatch` reported each match. A `SecAction` always matches: it
        // is reported when it has a `block` or a message.
        let says_something =
            !matches!(rule.kind, RuleKind::SecAction) || rule.has_block() || !self.rm.message.is_empty();
        if self.is_reported() && !rule.multi_match && says_something {
            keep(self.t, self.rm);
        }
    }

    /// Whether the message goes to a log.
    fn is_reported(&self) -> bool {
        self.rm.server_logged() || self.rm.audit_logged()
    }
}

/// Keeps a message in the transaction, and sends it to the server log when
/// it goes there (the line of a rule that interrupts is the log of the
/// intervention).
fn keep<'a>(t: &mut Transaction<'a>, message: RuleMessage<'a>) {
    if message.server_logged() && !message.is_disruptive {
        t.ms.server_log(t.log_callback_data.as_deref(), &message, t);
    }
    t.outcome.rule_messages.push(message);
}
