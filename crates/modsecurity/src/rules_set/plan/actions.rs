//! What runs when a rule matches, in the order it runs: the rule's own
//! actions and those that `SecDefaultAction` and `SecRuleUpdateActionById`
//! add to it.

use std::ops::RangeInclusive;
use std::sync::Arc;

use crate::actions::rule_action::RuleAction;
use crate::rule::{Rule, Stage, stage};
use crate::rules_set::RulesBuilder;

/// The actions of a rule in its rule set (`crate::eval` runs them).
#[derive(Debug, Default)]
pub(crate) struct MatchActions {
    /// Run on every match of the rule, whatever becomes of its chain. First
    /// the actions that name the record of a collection, then the `setvar`s:
    /// `initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1` counts in the record it
    /// names. A `multiMatch` rule has a message for each match, so what
    /// describes the match (`severity`, `logdata`, `msg`, `tag`) follows.
    pub(crate) on_match: Vec<Arc<RuleAction>>,
    /// Run once the whole chain matched: the actions of `SecDefaultAction`,
    /// the rule's tags, the actions of `SecRuleUpdateActionById`, and the
    /// rule's other ones, but those the update replaces.
    pub(crate) on_chain_match: Vec<Arc<RuleAction>>,
    /// What `block` does: the disruptive action of `SecDefaultAction`.
    pub(crate) block: Vec<Arc<RuleAction>>,
}

/// The actions of `list` that run at `stages`.
fn at(list: &[Arc<RuleAction>], stages: RangeInclusive<Stage>) -> impl Iterator<Item = Arc<RuleAction>> {
    list.iter().filter(move |a| stages.contains(&stage(a))).cloned()
}

/// Whether the action `update` of `SecRuleUpdateActionById` replaces `own`: a
/// rule has one `severity`, `logdata` and `msg`, and one answer (the
/// disruptive action or `block`).
fn replaces(update: &RuleAction, own: &RuleAction) -> bool {
    match stage(own) {
        Stage::Severity | Stage::LogData | Stage::Msg => stage(update) == stage(own),
        _ => own.is_disruptive_or_block() && update.is_disruptive_or_block(),
    }
}

impl MatchActions {
    pub(super) fn compile(rule: &Rule, rules: &RulesBuilder) -> MatchActions {
        let updates = rules.properties.exceptions.added_actions(rule.id());
        let (block, mut defaults): (Vec<_>, Vec<_>) = rules.properties.default_actions[rule.phase().index()]
            .actions
            .iter()
            .cloned()
            .partition(|a| a.is_disruptive());
        // A `block` there does nothing for a rule that has none.
        defaults.retain(|a| rule.has_block() || !matches!(**a, RuleAction::Block(_)));
        let mut own = rule.actions().all().to_vec();
        own.retain(|a| !updates.iter().any(|update| replaces(update, a)));

        let records = Stage::Record..=Stage::Record;
        let set_vars = Stage::SetVar..=Stage::SetVar;
        let mut on_match: Vec<_> = at(&defaults, records.clone())
            .chain(at(updates, records.clone()))
            .chain(at(&own, records))
            .chain(at(&defaults, set_vars.clone()))
            .chain(at(&own, set_vars.clone()))
            .chain(at(updates, set_vars))
            .collect();
        if rule.has_multi_match() && !rule.continues_chain() {
            on_match.extend(at(&own, Stage::Severity..=Stage::Msg));
            on_match.extend(at(&own, Stage::Tag..=Stage::Tag));
            on_match.extend(at(updates, Stage::Tag..=Stage::Msg));
        }
        let on_chain_match = at(&defaults, Stage::Tag..=Stage::Disruptive)
            .chain(at(&own, Stage::Tag..=Stage::Tag))
            .chain(at(updates, Stage::Tag..=Stage::Disruptive))
            .chain(at(&own, Stage::Severity..=Stage::Disruptive))
            .collect();
        MatchActions { on_match, on_chain_match, block }
    }

    /// Whether they have a `sanitizeMatchedBytes`.
    pub(super) fn keeps_matched_bytes(&self) -> bool {
        self.on_chain_match.iter().any(|a| matches!(&**a, RuleAction::Sanitize(s) if s.keeps_matched_bytes()))
    }

    /// Whether the logging actions (`log`, `nolog`, `auditlog`,
    /// `noauditlog`), in the order they run, report the message of the rule:
    /// to the server log or to the audit log, as `RuleMessage::server_logged`
    /// and `audit_logged` say after them.
    pub(super) fn reports(&self) -> bool {
        let (mut server_log, mut audit_log) = (None, true);
        for a in &self.on_chain_match {
            if let RuleAction::Logging(a) = &**a {
                server_log = a.server_log().or(server_log);
                audit_log = a.audit_log();
            }
        }
        server_log.unwrap_or(audit_log) || audit_log
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phases::Phase;
    use crate::rules_set::plan::Step;

    /// The names of the three lists, for the first rule of `phase`.
    fn compiled(conf: &str, phase: Phase) -> [String; 3] {
        let mut rules = RulesBuilder::new();
        rules.load(conf).unwrap();
        let rules = rules.build();
        let Step::Rule { chain, .. } = &rules.plan().for_phase(phase)[0] else { panic!("a rule") };
        let actions = &chain[0].actions;
        [&actions.on_match, &actions.on_chain_match, &actions.block]
            .map(|list| list.iter().map(|a| a.name()).collect::<Vec<_>>().join(" "))
    }

    #[test]
    fn what_the_rule_set_adds() {
        let conf = r#"
            SecDefaultAction "phase:1,log,auditlog,deny,status:403,t:lowercase,setvar:tx.a=+1"
            SecRule ARGS "@rx x" "id:1,phase:1,block,tag:'own',setvar:tx.c=1,initcol:ip=x,skip:1"
            SecRule ARGS "@rx x" "id:2,phase:2,block"
            SecRuleUpdateActionById 1 "tag:'updated',t:trim,setvar:tx.b=+1,setsid:y"
        "#;
        assert_eq!(
            compiled(conf, Phase::RequestHeaders),
            ["setsid initcol setvar setvar setvar", "log auditlog status tag tag block skip", "deny"]
        );
        // Phase 2 has no SecDefaultAction.
        assert_eq!(compiled(conf, Phase::RequestBody), ["", "block", ""]);
    }

    /// A rule has one severity, logdata, msg and answer: the update's.
    #[test]
    fn what_an_update_replaces() {
        let conf = |update: &str| {
            format!(
                "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,msg:'m',logdata:'d',severity:2,tag:'t'\"\n\
                 SecRuleUpdateActionById 1 \"{update}\""
            )
        };
        let on_chain_match = |update| compiled(&conf(update), Phase::RequestHeaders)[1].clone();
        assert_eq!(on_chain_match("tag:'u'"), "tag tag severity logdata msg deny");
        assert_eq!(on_chain_match("msg:'u',pass"), "tag msg pass severity logdata");
        assert_eq!(on_chain_match("severity:5,logdata:'u',block"), "tag severity logdata block msg");
    }

    /// `multiMatch` has a message for each match; a chained rule has none of
    /// its own.
    #[test]
    fn what_describes_each_match() {
        let rule = "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,multiMatch,msg:'m',tag:'t',setvar:tx.a=1,skip:1\"";
        let [on_match, on_chain_match, _] = compiled(rule, Phase::RequestHeaders);
        assert_eq!((&*on_match, &*on_chain_match), ("setvar msg tag", "tag msg skip pass"));
    }

    /// A `block` in SecDefaultAction is for the rules that have one.
    #[test]
    fn a_default_block() {
        let conf = |own: &str| {
            format!("SecDefaultAction \"phase:1,deny,block,log\"\nSecRule ARGS \"@rx x\" \"id:1,phase:1{own}\"")
        };
        assert_eq!(compiled(&conf(",pass"), Phase::RequestHeaders)[1], "log pass");
        assert_eq!(compiled(&conf(",block"), Phase::RequestHeaders)[1], "block log block");
    }
}
