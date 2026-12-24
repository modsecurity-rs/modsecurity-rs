//! A rule: `SecRule`, `SecAction` or `SecRuleScript`, with its actions and
//! transformations, as the configuration gave it (`crate::eval` runs it).
//!
//! What the three have in common is [`Rule`]; what differs is its
//! [`RuleKind`]. The rules that `chain` joins are a [`Chain`]: a list.

mod actions;
pub mod message;
pub mod sec_rule;

pub use actions::Actions;
pub(crate) use actions::{Stage, stage};
/// The id of a rule (`id:N`). A rule without one (a `SecAction` may have
/// none, a chained rule has none) holds `None` in its `Option<Id>`.
pub use modsecurity_seclang::values::Id;

/// Whether `id` is in one of `ranges` (a rule without an id is in none).
pub(crate) fn id_in(id: Option<Id>, ranges: &[std::ops::RangeInclusive<Id>]) -> bool {
    id.is_some_and(|id| ranges.iter().any(|range| range.contains(&id)))
}

use std::sync::Arc;

use crate::actions::RuleAction;
use crate::actions::transformation::Transformation;
use crate::lua::Lua;
use crate::rule::sec_rule::SecRule;
use crate::transaction::Transaction;
use modsecurity_seclang::values::Phase;

/// Which directive a rule is, with what only that kind has.
#[derive(Debug)]
#[expect(clippy::enum_variant_names, reason = "the variants are the names of the directives")]
pub enum RuleKind {
    /// A `SecRule`: its variables and operator.
    SecRule(SecRule),
    /// A `SecAction`: actions only; it always matches.
    SecAction,
    /// A `SecRuleScript`: its Lua script.
    SecRuleScript(Lua),
}

/// What a rule says about itself, for the logs.
#[derive(Debug, Default)]
pub struct Metadata {
    /// `rev`.
    pub rev: String,
    /// `ver`.
    pub ver: String,
    /// `accuracy`.
    pub accuracy: u8,
    /// `maturity`.
    pub maturity: u8,
}

/// The actions of a rule: what they say of the rule, what runs when it
/// matches, and its transformations.
#[derive(Debug, Default)]
pub struct RuleActions {
    pub id: Option<Id>,
    pub phase: Option<Phase>,
    pub metadata: Metadata,
    /// The rule has the `chain` action.
    pub chain: bool,
    pub actions: Vec<RuleAction>,
    pub transformations: Vec<Transformation>,
}

impl RuleActions {
    /// Adds an action that runs when the rule matches.
    pub(crate) fn add(&mut self, action: RuleAction) {
        self.actions.push(action);
    }
}

/// A rule and the rules that continue it (the ones after a rule with the
/// `chain` action), in order: it matches when all of them do. A rule alone
/// is a chain of one. The first one names the chain: only it has an id and
/// a disruptive action.
#[derive(Debug, Clone)]
pub struct Chain {
    /// Shared by the rule sets the chain was merged into and their plans.
    first: Arc<Rule>,
    others: Vec<Arc<Rule>>,
}

impl Chain {
    pub fn new(first: Rule) -> Self {
        Chain { first: Arc::new(first), others: Vec::new() }
    }

    /// Adds the rule that continues the chain.
    pub fn push(&mut self, rule: Rule) {
        self.others.push(Arc::new(rule));
    }

    pub fn first(&self) -> &Arc<Rule> {
        &self.first
    }

    pub fn rules(&self) -> impl Iterator<Item = &Arc<Rule>> {
        std::iter::once(&self.first).chain(&self.others)
    }
}

/// A rule of a configuration.
#[derive(Debug)]
pub struct Rule {
    /// Where the rule was read.
    file_name: String,
    line_number: usize,
    phase: Phase,
    /// `id:N`: every `SecRule` that starts a chain has one.
    rule_id: Option<Id>,
    metadata: Metadata,
    /// The next `SecRule` or `SecRuleScript` continues this rule (the
    /// `chain` action).
    is_continued: bool,

    actions: Actions,
    transformations: Vec<Transformation>,

    // Whether the rule has `capture` and `multiMatch`, which are not kept
    // with its actions.
    capture: bool,
    multi_match: bool,

    kind: RuleKind,
}

impl Rule {
    /// Builds a rule from its actions and its kind specific part. Without
    /// a `phase`, a rule is in the phase of the request headers. A
    /// `SecAction` is a rule alone, whatever its actions say.
    pub fn new(actions: RuleActions, file_name: &str, line_number: usize, kind: RuleKind) -> Self {
        let RuleActions { id, phase, metadata, chain, actions, transformations } = actions;
        let mut r = Rule {
            file_name: file_name.to_string(),
            line_number,
            phase: phase.unwrap_or(Phase::RequestHeaders),
            rule_id: id,
            metadata,
            is_continued: chain && !matches!(kind, RuleKind::SecAction),
            actions: Actions::default(),
            transformations,
            capture: false,
            multi_match: false,
            kind,
        };
        for a in actions {
            match a {
                RuleAction::Capture => r.capture = true,
                RuleAction::MultiMatch => r.multi_match = true,
                a => r.actions.add(a),
            }
        }
        r
    }

    /// The file the rule was read from.
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    /// The line of [`Self::file_name`] the rule was read at.
    pub fn line_number(&self) -> usize {
        self.line_number
    }

    /// `id:N`, when the rule has one.
    pub fn id(&self) -> Option<Id> {
        self.rule_id
    }

    /// `rev`, `ver`, `accuracy` and `maturity`.
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// Which directive the rule is.
    pub fn kind(&self) -> &RuleKind {
        &self.kind
    }

    /// Whether the rule that comes next in the configuration continues this
    /// one. When there is none, the chain does not match.
    pub fn is_continued(&self) -> bool {
        self.is_continued
    }

    /// The phase the rule runs in.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn set_phase(&mut self, phase: Phase) {
        self.phase = phase;
    }

    /// The id as the logs write it: 0 for a rule without one.
    pub fn logged_id(&self) -> Id {
        self.rule_id.unwrap_or(0)
    }

    /// The rule id for `SecRule`s, `file:line` otherwise.
    pub fn reference(&self) -> String {
        match self.kind {
            RuleKind::SecRule(_) => self.logged_id().to_string(),
            _ => format!("{}:{}", self.file_name, self.line_number),
        }
    }

    pub fn as_sec_rule(&self) -> Option<&SecRule> {
        match &self.kind {
            RuleKind::SecRule(o) => Some(o),
            _ => None,
        }
    }

    pub fn has_capture(&self) -> bool {
        self.capture
    }
    pub fn has_disruptive_action(&self) -> bool {
        self.actions.disruptive().is_some()
    }
    pub fn has_block(&self) -> bool {
        self.actions.all().iter().any(|a| matches!(**a, RuleAction::Block))
    }
    pub fn has_multi_match(&self) -> bool {
        self.multi_match
    }

    /// The `severity` of the rule.
    pub fn severity(&self) -> Option<u8> {
        self.actions.severity()
    }

    pub fn transformations(&self) -> &[Transformation] {
        &self.transformations
    }

    /// The run time actions of the rule.
    pub fn actions(&self) -> &Actions {
        &self.actions
    }

    /// Whether the rule has the tag `name`, as written: a macro in a tag
    /// expands to nothing here (this is asked of a rule set, outside of
    /// any transaction).
    pub fn has_tag_as_written(&self, name: &str) -> bool {
        self.actions.tags().any(|tag| *tag.text() == *name.as_bytes())
    }

    /// Whether the rule's `msg` is `name`, as written (see
    /// [`Self::has_tag_as_written`]).
    pub fn msg_is(&self, name: &str) -> bool {
        self.actions.msg().is_some_and(|msg| *msg.text() == *name.as_bytes())
    }

    /// Whether one of the rule's `tag`s expands to `name`.
    pub fn has_expanded_tag(&self, name: &str, t: &Transaction<'_>) -> bool {
        self.actions.tags().any(|tag| *tag.expand_in_rule(t, self) == *name.as_bytes())
    }

    /// The `(prefix, uri)` of the rule's `xmlns` actions, including the
    /// ones added by `SecRuleUpdateActionById`: the run time actions, then
    /// the added ones.
    pub fn xml_namespaces<'s>(&'s self, t: &'s Transaction<'_>) -> Vec<(&'s str, &'s str)> {
        let ex = &t.rules.properties.exceptions;
        let own = self.actions.all().iter();
        own.chain(ex.added_actions(self.rule_id))
            .filter_map(|a| match &**a {
                RuleAction::XmlNs { prefix, uri } => Some((prefix.as_str(), uri.as_str())),
                _ => None,
            })
            .collect()
    }
}
