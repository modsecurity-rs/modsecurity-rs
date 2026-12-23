//! The plan of a rule set: what its rules do, worked out once.
//!
//! A rule alone does not say what runs. Its transformations depend on the
//! `SecDefaultAction` of its phase and on `SecRuleUpdateActionById`; its
//! targets on `SecRuleUpdateTargetById`, `...ByTag` and `...ByMsg`; and
//! `SecRuleRemoveById`, `...ByTag` and `...ByMsg` decide whether it runs
//! at all; its actions are its own and those of `SecDefaultAction` and
//! `SecRuleUpdateActionById`. All of these are directives of the rule set, so the answer is
//! the same for every transaction: [`Plan::compile`] works it out when
//! the rule set is built (`RulesBuilder::build`) and the evaluation
//! follows the plan.
//!
//! What a transaction changes while it runs (`ctl:ruleRemoveById`,
//! `ctl:ruleRemoveTargetById`, ...) is still looked at during the
//! evaluation.
//!
//! The plan also says what the evaluation of a rule leaves out because no
//! one can tell: a plain value, for a rule that cannot match one
//! ([`Link::skips_plain`]); a test of a `TX` variable that does not match
//! ([`TxTest`]); the description of a match that no log reports
//! ([`Link::unreported`]). Each is decided from the rule alone, whatever
//! the other rules do. The debug log can tell, so a rule set that logs its
//! rules leaves nothing out: at level 9 every rule is evaluated in full.

mod actions;
mod tx_test;

use std::sync::Arc;

use crate::actions::transformation::Transformation;
use crate::phases::{NUMBER_OF_PHASES, Phase};
use crate::rule::sec_rule::SecRule;
use crate::rule::{Rule, RuleKind};
use crate::rules_set::RulesBuilder;
use crate::rules_set::entry::Entry;
use crate::rules_set::exceptions::TargetUpdate;
use crate::variables::variable::Variable;
use crate::variables::variable_value::VariableValue;
use modsecurity_collections::key_exclusions::same_name;

pub(crate) use actions::MatchActions;
pub(crate) use tx_test::TxTest;

/// The plan of a rule set: the steps of each phase, in order.
#[derive(Debug)]
pub(crate) struct Plan {
    phases: [Vec<Step>; NUMBER_OF_PHASES],
}

/// An entry of a phase.
#[derive(Debug, Clone)]
pub(crate) enum Step {
    /// A `SecMarker`, by its name.
    Marker { name: String },
    /// A rule that runs, with the plan of each rule of its chain (itself
    /// first).
    Rule { rule: Arc<Rule>, chain: Arc<[Link]> },
    /// A rule that a directive removed. It keeps its place: `skip` counts
    /// it.
    Removed { rule: Arc<Rule>, by: RemovedBy },
}
/// The directive that removed a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemovedBy {
    Id,
    Msg,
    Tag,
}

impl RemovedBy {
    /// The directive, as the debug log names it.
    pub(crate) fn directive(self) -> &'static str {
        match self {
            RemovedBy::Id => "an SecRuleRemove",
            RemovedBy::Msg => "a SecRuleRemoveByMsg",
            RemovedBy::Tag => "a SecRuleRemoveByTag",
        }
    }
}

/// What one rule of a chain does in its rule set.
#[derive(Debug, Default)]
pub struct Link {
    /// The transformations applied to each value, in order: the ones of
    /// `SecDefaultAction` (unless the rule has a `t:none`), the rule's
    /// own after its last `t:none`, then the ones of
    /// `SecRuleUpdateActionById` (likewise).
    pub(crate) transformations: Vec<Transformation>,
    /// Their names, joined with `,`.
    pub(crate) transformation_path: String,
    /// The rule's own targets that no `SecRuleUpdateTarget...` excludes:
    /// positions in the variables of the `SecRule`.
    pub(crate) targets: Vec<usize>,
    /// The targets that `SecRuleUpdateTarget...` directives add.
    pub(crate) added_targets: Vec<Arc<Variable>>,
    /// The `!TARGET`s of `SecRuleUpdateTarget...` directives.
    excluded_targets: Vec<Arc<Variable>>,
    /// What runs when the rule matches.
    pub(crate) actions: MatchActions,
    /// Whether the actions of the chain (the ones its first rule runs)
    /// have a `sanitizeMatchedBytes`: its rules keep what their operators
    /// match.
    pub(crate) keeps_matched_bytes: bool,
    /// Whether the rule cannot match a plain value (ASCII letters and
    /// digits only): its operator does not match one, and its
    /// transformations give a plain value for a plain value. Such values
    /// are not transformed or given to the operator.
    pub(crate) skips_plain: bool,
    /// Whether a `SecRemoveScoreById` or `SecRemoveScoreByTag` removes the
    /// scores the rule sets. They name the chain by its first rule, whose id
    /// and tags are the chain's.
    pub(crate) score_removed: bool,
    /// The `TX` variable that decides whether the rule matches, when one
    /// does.
    pub(crate) tx_test: Option<TxTest>,
    /// Whether no message of the rule is ever reported: it is a rule of
    /// no chain, without `multiMatch`, and the logging actions that run
    /// when it matches leave the server log and the audit log off
    /// ([`MatchActions::reports`]). What only describes the match in the
    /// message is then left out: the tags, what matched and where.
    pub(crate) unreported: bool,
}

impl Plan {
    pub(crate) fn compile(rules: &RulesBuilder) -> Plan {
        let phases = Phase::ALL
            .map(|phase| rules.by_phase.for_phase(phase).iter().map(|entry| Step::compile(entry, rules)).collect());
        Plan { phases }
    }

    /// The steps of `phase`.
    pub(crate) fn for_phase(&self, phase: Phase) -> &[Step] {
        &self.phases[phase.index()]
    }
}

impl Step {
    fn compile(entry: &Entry, rules: &RulesBuilder) -> Step {
        let rule = match entry {
            Entry::Marker(marker) => return Step::Marker { name: marker.name.clone() },
            Entry::Rule(rule) => rule,
        };
        let ex = &rules.properties.exceptions;
        let by = if ex.removes_id(rule.id()) {
            Some(RemovedBy::Id)
        } else if ex.removed_msgs().iter().any(|msg| rule.msg_is(msg)) {
            Some(RemovedBy::Msg)
        } else if ex.removed_tags().iter().any(|tag| rule.has_tag_as_written(tag)) {
            Some(RemovedBy::Tag)
        } else {
            None
        };
        if let Some(by) = by {
            return Step::Removed { rule: rule.clone(), by };
        }
        // What the first rule of a chain says for all of them.
        let keeps_matched_bytes = MatchActions::compile(rule, rules).keeps_matched_bytes();
        let score_removed = ex.removes_score_of(rule);
        let chain = rule.chain().map(|r| Link::compile(r, keeps_matched_bytes, score_removed, rules)).collect();
        Step::Rule { rule: rule.clone(), chain }
    }
}

impl Link {
    fn compile(rule: &Rule, keeps_matched_bytes: bool, score_removed: bool, rules: &RulesBuilder) -> Link {
        let transformations = Self::transformations(rule, rules);
        let skips_plain = matches!(rule.kind(), RuleKind::SecRule(r)
            if !r.operator.is_negated() && r.operator.op.never_matches_plain())
            && transformations.iter().all(Transformation::keeps_plain);
        let transformation_path = transformations.iter().map(Transformation::name).collect::<Vec<_>>().join(",");

        // SecRuleUpdateTargetByTag, ...ByMsg and ...ById, in this order:
        // a `!TARGET` excludes, anything else is added.
        let ex = &rules.properties.exceptions;
        let by_tag = ex.target_updates_by_tag().iter().filter(|(tag, _)| rule.has_tag_as_written(tag)).map(|(_, v)| v);
        let by_msg = ex.target_updates_by_msg().iter().filter(|(msg, _)| rule.msg_is(msg)).map(|(_, v)| v);
        let by_id = ex.target_updates_by_id(rule.id()).iter();
        let (mut added_targets, mut excluded_targets) = (Vec::new(), Vec::new());
        for update in by_tag.chain(by_msg).chain(by_id) {
            match update {
                TargetUpdate::Add(target) => added_targets.push(Arc::clone(target)),
                TargetUpdate::Exclude(target) => excluded_targets.push(Arc::clone(target)),
            }
        }

        let own = rule.as_sec_rule().map_or(&[][..], |r| &r.variables);
        let excluded = |v: &Variable| excluded_targets.iter().any(|e: &Arc<Variable>| v.same_as(e));
        let targets = (0..own.len()).filter(|&i| !excluded(&own[i])).collect();

        let actions = MatchActions::compile(rule, rules);
        let alone = !rule.has_chain_action() && !rule.continues_chain() && !rule.has_multi_match();
        let unreported = alone && !actions.reports();

        // The one target is all the rule reads, and evaluating the rule
        // does nothing before its operator matches (a chain that keeps
        // what it matched first forgets what the chain before it kept).
        let tx_test = match rule.as_sec_rule() {
            Some(SecRule { variables, operator, .. })
                if added_targets.is_empty()
                    && transformations.is_empty()
                    && !keeps_matched_bytes
                    && operator.evaluate_alone(b"").is_some() =>
            {
                match &variables[..] {
                    [variable] => TxTest::of(variable),
                    _ => None,
                }
            }
            _ => None,
        };

        Link {
            transformations,
            transformation_path,
            targets,
            added_targets,
            excluded_targets,
            actions,
            keeps_matched_bytes,
            skips_plain,
            tx_test,
            unreported,
            score_removed,
        }
    }

    fn transformations(rule: &Rule, rules: &RulesBuilder) -> Vec<Transformation> {
        let mut list = Vec::new();
        let own = rule.transformations();

        // The ones of SecDefaultAction, unless the rule has a `t:none`.
        if !own.iter().any(Transformation::is_none) {
            let defaults = &rules.properties.default_actions[rule.phase().index()];
            list.extend(defaults.transformations.iter().cloned());
        }

        // The rule's own, then the ones of SecRuleUpdateActionById: of
        // each list, what follows its last `t:none`.
        fn after_last_none(all: &[Transformation]) -> &[Transformation] {
            &all[all.iter().rposition(Transformation::is_none).map_or(0, |i| i + 1)..]
        }
        list.extend_from_slice(after_last_none(own));
        list.extend_from_slice(after_last_none(rules.properties.exceptions.added_transformations(rule.id())));
        list
    }

    /// Whether a `!TARGET` of a `SecRuleUpdateTarget...` directive
    /// excludes the value `v`: for `COLLECTION:/regex/`, a value of that
    /// collection whose key the regex matches (`!ARGS:/regex/` excludes no
    /// value of `ARGS_NAMES`; that is `!ARGS_NAMES:/regex/`); otherwise by
    /// full name. Names ignore case ([`same_name`]).
    pub(crate) fn excludes_value(&self, v: &VariableValue) -> bool {
        self.excluded_targets.iter().any(|e| match e.regex() {
            Some(r) => same_name(v.collection(), e.collection_name().as_bytes()) && r.is_match(v.key()),
            None => same_name(v.key_with_collection(), e.full_name().as_bytes()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules_set::Rules;

    fn rules(conf: &str) -> Rules {
        let mut rules = RulesBuilder::new();
        rules.load(conf).unwrap();
        rules.build()
    }

    /// The plan of the rules of phase 1: `removed` or the transformation
    /// path and the targets of each rule of the chain.
    fn phase1(rules: &Rules) -> Vec<String> {
        let describe = |rule: &Rule, link: &Link| {
            let own = rule.as_sec_rule().map_or(&[][..], |r| &r.variables);
            let targets = link.targets.iter().map(|&i| own[i].full_name());
            let added = link.added_targets.iter().map(|v| v.full_name());
            format!("[{}] {}", link.transformation_path, targets.chain(added).collect::<Vec<_>>().join("|"))
        };
        rules
            .plan()
            .for_phase(Phase::RequestHeaders)
            .iter()
            .map(|step| match step {
                Step::Marker { .. } => "marker".to_string(),
                Step::Removed { by, .. } => format!("removed by {}", by.directive()),
                Step::Rule { rule, chain } => {
                    rule.chain().zip(chain.iter()).map(|(r, l)| describe(r, l)).collect::<Vec<_>>().join(" -> ")
                }
            })
            .collect()
    }

    #[test]
    fn transformations() {
        let plan = phase1(&rules(
            r#"
            SecDefaultAction "phase:1,pass,t:lowercase"
            SecRule ARGS "@rx x" "id:1,phase:1,pass,t:trim"
            SecRule ARGS "@rx x" "id:2,phase:1,pass,t:trim,t:none,t:urlDecode,t:length"
            SecRule ARGS "@rx x" "id:3,phase:1,pass,t:trim,chain"
                SecRule ARGS "@rx x" "t:none,t:hexEncode"
            SecRuleUpdateActionById 1 "t:none,t:sha1"
            "#,
        ));
        assert_eq!(
            plan,
            [
                // The default, the rule's own, then the update's after its t:none.
                "[t:lowercase,t:trim,t:sha1] ARGS",
                // A t:none drops the default and what precedes it.
                "[t:urlDecode,t:length] ARGS",
                "[t:lowercase,t:trim] ARGS -> [t:hexEncode] ARGS",
            ]
        );
    }

    #[test]
    fn targets() {
        let plan = phase1(&rules(
            r#"
            SecRule ARGS|REQUEST_COOKIES|ARGS_NAMES "@rx x" "id:1,phase:1,pass,tag:'a',msg:'m'"
            SecRule ARGS|REQUEST_COOKIES "@rx x" "id:2,phase:1,pass,tag:'b'"
            SecRuleUpdateTargetById 1 "!REQUEST_COOKIES"
            SecRuleUpdateTargetById 1 "!ARGS:skipped"
            SecRuleUpdateTargetByTag a "REQUEST_URI"
            SecRuleUpdateTargetByMsg m "!ARGS_NAMES"
            SecRuleUpdateTargetByTag b "XML:/*"
            "#,
        ));
        // `!ARGS:skipped` leaves ARGS in the list: it excludes a value.
        assert_eq!(plan, ["[] ARGS|REQUEST_URI", "[] ARGS|REQUEST_COOKIES|XML:/*"]);
    }

    #[test]
    fn removed_rules_keep_their_place() {
        let conf = r#"
            SecRule ARGS "@rx x" "id:1,phase:1,pass,tag:'t'"
            SecMarker HERE
            SecRule ARGS "@rx x" "id:2,phase:1,pass,msg:'m'"
            SecRule ARGS "@rx x" "id:3,phase:1,pass"
            SecAction "id:4,phase:1,pass"
            SecRuleRemoveByTag t
            SecRuleRemoveByMsg m
            SecRuleRemoveById 3
        "#;
        assert_eq!(
            phase1(&rules(conf)),
            [
                "removed by a SecRuleRemoveByTag",
                "marker",
                "removed by a SecRuleRemoveByMsg",
                "removed by an SecRuleRemove",
                "[] ",
            ]
        );
    }

    /// The directives are matched with tags and messages as written: a
    /// macro in them expands to nothing. (They used to be expanded for
    /// each transaction, as in C++.)
    #[test]
    fn tags_and_messages_are_matched_as_written() {
        let conf = r#"
            SecAction "id:1,phase:1,pass,setvar:tx.kind=attack"
            SecRule ARGS "@rx x" "id:2,phase:1,pass,tag:'%{tx.kind}-sqli'"
            SecRule ARGS "@rx x" "id:3,phase:1,pass,tag:'%{tx.kind}-xss'"
            SecRuleRemoveByTag attack-sqli
            SecRuleRemoveByTag -xss
        "#;
        assert_eq!(phase1(&rules(conf)), ["[] ", "[] ARGS", "removed by a SecRuleRemoveByTag"]);
    }

    #[test]
    fn a_new_load_makes_a_new_plan() {
        let rules = rules(r#"SecRule ARGS "@rx x" "id:1,phase:1,pass""#);
        assert_eq!(phase1(&rules), ["[] ARGS"]);
        let mut rules = rules.into_builder();
        rules.load("SecRuleRemoveById 1\nSecRule ARGS \"@rx x\" \"id:2,phase:1,pass,t:trim\"").unwrap();
        assert_eq!(phase1(&rules.build()), ["removed by an SecRuleRemove", "[t:trim] ARGS"]);
    }
}
