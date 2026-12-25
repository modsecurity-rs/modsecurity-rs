//! The plan of a rule set: what its rules do, worked out once.
//!
//! A rule alone does not say what runs. Its transformations depend on the
//! `SecDefaultAction` of its phase and on `SecRuleUpdateActionById`; its
//! targets on `SecRuleUpdateTargetById`, `...ByTag` and `...ByMsg`; and
//! `SecRuleRemoveById`, `...ByTag` and `...ByMsg` decide whether it runs
//! at all; its actions are its own and those of `SecDefaultAction` and
//! `SecRuleUpdateActionById`. All of these are directives of the rule set,
//! so the answer is the same for every transaction: [`Plan::compile`] works
//! it out when the rule set is built (`RulesBuilder::build`) and the
//! evaluation follows the plan.
//!
//! What a transaction changes while it runs (`ctl:ruleRemoveById`,
//! `ctl:ruleRemoveTargetById`, ...) is still looked at during the
//! evaluation.

mod actions;

use std::sync::Arc;

use crate::actions::transformation::Transformation;
use crate::rule::{Chain, Rule};
use crate::rule_set::RulesBuilder;
use crate::rule_set::entry::Entry;
use crate::variables::variable::Target;
use modsecurity_seclang::values::Phase;

pub(crate) use actions::MatchActions;

/// The plan of a rule set: the steps of each phase, in order.
#[derive(Debug)]
pub(crate) struct Plan {
    phases: [Vec<Step>; Phase::ALL.len()],
    /// The names of `JWT:name` that a rule reads and no `SecJwt` has.
    jwts_not_configured: Vec<String>,
}

/// An entry of a phase.
#[derive(Debug)]
pub(crate) enum Step {
    /// A `SecMarker`, by its name.
    Marker { name: String },
    /// A rule that runs, with the ones chained to it.
    Chain(ChainPlan),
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

/// What a chain of rules does in its rule set.
#[derive(Debug)]
pub(crate) struct ChainPlan {
    /// Its rules, in order: one for a rule alone.
    pub(crate) links: Vec<Link>,
    /// Whether the actions of its first rule have a `sanitizeMatchedBytes`:
    /// the rules keep what their operators match.
    pub(crate) keeps_matched_bytes: bool,
    /// Whether a `SecRemoveScoreById` or `SecRemoveScoreByTag` removes the
    /// scores its rules set. They name the chain by its first rule, whose id
    /// and tags are the chain's.
    pub(crate) score_removed: bool,
}

/// What one rule of a chain does in its rule set.
#[derive(Debug)]
pub(crate) struct Link {
    /// The rule as the configuration gave it.
    pub(crate) rule: Arc<Rule>,
    /// The transformations applied to each value, in order: the ones of
    /// `SecDefaultAction` (unless the rule has a `t:none`), the rule's
    /// own after its last `t:none`, then the ones of
    /// `SecRuleUpdateActionById` (likewise).
    pub(crate) transformations: Vec<Transformation>,
    /// Their names, joined with `,`.
    pub(crate) transformation_path: String,
    /// What the rule inspects: its own targets, then the ones
    /// `SecRuleUpdateTarget...` directives add, without what it or they
    /// exclude.
    pub(crate) targets: Vec<Target>,
    /// What runs when the rule matches.
    pub(crate) actions: MatchActions,
    /// Whether the rule cannot match a plain value (ASCII letters and
    /// digits only), as most values of a request are: its operator matches
    /// none, and its transformations give a plain value for one.
    pub(crate) skips_plain: bool,
}

impl Plan {
    pub(crate) fn compile(rules: &RulesBuilder) -> Plan {
        let phases: [Vec<Step>; _] = Phase::ALL
            .map(|phase| rules.by_phase.for_phase(phase).iter().map(|entry| Step::compile(entry, rules)).collect());
        let links = phases.iter().flatten().flat_map(|step| match step {
            Step::Chain(chain) => chain.links.as_slice(),
            Step::Marker { .. } | Step::Removed { .. } => &[],
        });
        let jwts_not_configured = rules.properties.jwt_checks.not_configured(links.flat_map(|link| &link.targets));
        Plan { phases, jwts_not_configured }
    }

    /// The names of `JWT:name` that a rule reads and no `SecJwt` has.
    pub(crate) fn jwts_not_configured(&self) -> &[String] {
        &self.jwts_not_configured
    }

    /// The steps of `phase`.
    pub(crate) fn for_phase(&self, phase: Phase) -> &[Step] {
        &self.phases[phase.index()]
    }
}

impl Step {
    fn compile(entry: &Entry, rules: &RulesBuilder) -> Step {
        let chain = match entry {
            Entry::Marker(name) => return Step::Marker { name: name.clone() },
            Entry::Chain(chain) => chain,
        };
        // It is removed as its first rule is.
        let rule = chain.first();
        let ex = &rules.properties.exceptions;
        let by = if ex.removes_id(rule.id) {
            Some(RemovedBy::Id)
        } else if ex.removed_msgs.iter().any(|msg| rule.msg_is(msg)) {
            Some(RemovedBy::Msg)
        } else if ex.removed_tags.iter().any(|tag| rule.has_tag_as_written(tag)) {
            Some(RemovedBy::Tag)
        } else {
            None
        };
        match by {
            Some(by) => Step::Removed { rule: rule.clone(), by },
            None => Step::Chain(ChainPlan::compile(chain, rules)),
        }
    }
}

impl ChainPlan {
    fn compile(chain: &Chain, rules: &RulesBuilder) -> ChainPlan {
        let links: Vec<Link> = chain.rules().map(|rule| Link::compile(rule, chain, rules)).collect();
        ChainPlan {
            keeps_matched_bytes: links[0].actions.keeps_matched_bytes(),
            score_removed: rules.properties.exceptions.removes_score_of(chain.first()),
            links,
        }
    }

    /// The first rule: the one that names the chain.
    pub(crate) fn first(&self) -> &Rule {
        &self.links[0].rule
    }
}

impl Link {
    /// The link of `rule`, a rule of `chain`.
    fn compile(rule: &Arc<Rule>, chain: &Chain, rules: &RulesBuilder) -> Link {
        let transformations = Self::transformations(rule, rules);
        let skips_plain = rule.as_sec_rule().is_some_and(|r| r.operator.never_matches_plain())
            && transformations.iter().all(Transformation::keeps_plain);
        let transformation_path = transformations.iter().map(Transformation::name).collect::<Vec<_>>().join(",");

        // Its own, then those of SecRuleUpdateTargetByTag, ...ByMsg and
        // ...ById.
        let ex = &rules.properties.exceptions;
        let own = rule.as_sec_rule().map(|r| &r.targets);
        let by_tag = ex.target_updates_by_tag.iter().filter(|(tag, _)| rule.has_tag_as_written(tag)).map(|(_, t)| &**t);
        let by_msg = ex.target_updates_by_msg.iter().filter(|(msg, _)| rule.msg_is(msg)).map(|(_, t)| &**t);
        let by_id = ex.target_updates_by_id(rule.id).iter().map(|t| &**t);
        let targets = Target::of(&own.into_iter().chain(by_tag).chain(by_msg).chain(by_id).collect::<Vec<_>>());

        let is_first = Arc::ptr_eq(rule, chain.first());
        let actions = MatchActions::compile(rule, is_first, rules);
        Link { rule: rule.clone(), transformations, transformation_path, targets, actions, skips_plain }
    }

    fn transformations(rule: &Rule, rules: &RulesBuilder) -> Vec<Transformation> {
        let mut list = Vec::new();
        let own = &rule.transformations;

        // The ones of SecDefaultAction, unless the rule has a `t:none`.
        if !own.iter().any(Transformation::is_none) {
            let defaults = &rules.properties.default_actions[rule.phase.index()];
            list.extend(defaults.transformations.iter().cloned());
        }

        // The rule's own, then the ones of SecRuleUpdateActionById: of
        // each list, what follows its last `t:none`.
        fn after_last_none(all: &[Transformation]) -> &[Transformation] {
            &all[all.iter().rposition(Transformation::is_none).map_or(0, |i| i + 1)..]
        }
        list.extend_from_slice(after_last_none(own));
        list.extend_from_slice(after_last_none(rules.properties.exceptions.added_transformations(rule.id)));
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule_set::Rules;

    fn rules(conf: &str) -> Rules {
        let mut rules = RulesBuilder::new();
        rules.load(conf).unwrap();
        rules.build()
    }

    /// The plan of the rules of phase 1: `removed` or the transformation
    /// path and the targets of each rule of the chain.
    fn phase1(rules: &Rules) -> Vec<String> {
        let describe = |link: &Link| {
            let targets: Vec<_> = link.targets.iter().map(|target| target.variable.full_name()).collect();
            format!("[{}] {}", link.transformation_path, targets.join("|"))
        };
        rules
            .plan()
            .for_phase(Phase::RequestHeaders)
            .iter()
            .map(|step| match step {
                Step::Marker { .. } => "marker".to_string(),
                Step::Removed { by, .. } => format!("removed by {}", by.directive()),
                Step::Chain(chain) => chain.links.iter().map(describe).collect::<Vec<_>>().join(" -> "),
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
