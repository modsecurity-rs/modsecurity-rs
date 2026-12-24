//! A rule: `SecRule`, `SecAction` or `SecRuleScript`, with its actions and
//! transformations, as the configuration gave it (`crate::eval` runs it).
//!
//! What the three have in common is [`Rule`]; what differs is its
//! [`RuleKind`]. The rules that `chain` joins are a [`Chain`]: a list.

mod actions;
pub mod message;

pub use actions::Actions;
pub(crate) use actions::{Stage, stage};
/// The id of a rule (`id:N`). A rule without one (a `SecAction` may have
/// none, a chained rule has none) holds `None` in its `Option<Id>`.
pub use modsecurity_seclang::values::Id;

use std::sync::Arc;

use crate::actions::RuleAction;
use crate::actions::transformation::Transformation;
use crate::lua::Lua;
use crate::operators::operator::RuleOperator;
use crate::transaction::Transaction;
use crate::variables::variable::Targets;
use modsecurity_seclang::values::Phase;

/// Whether `id` is in one of `ranges` (a rule without an id is in none).
pub(crate) fn id_in(id: Option<Id>, ranges: &[std::ops::RangeInclusive<Id>]) -> bool {
    id.is_some_and(|id| ranges.iter().any(|range| range.contains(&id)))
}

/// What only a `SecRule` has.
#[derive(Debug)]
pub struct SecRule {
    /// As the rule is written: what it inspects in its rule set is in its
    /// plan ([`Link::targets`](crate::rules_set::plan::Link)).
    pub targets: Targets,
    pub operator: RuleOperator,
}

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
    /// It has `capture`, `multiMatch`.
    pub capture: bool,
    pub multi_match: bool,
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
    pub file_name: String,
    pub line_number: usize,
    /// `id:N`: every rule that starts a chain has one, but a `SecAction`.
    pub id: Option<Id>,
    pub phase: Phase,
    pub metadata: Metadata,
    /// The next `SecRule` or `SecRuleScript` continues this rule (the
    /// `chain` action). When there is none, its chain does not match.
    pub is_continued: bool,
    /// The operator keeps what it captured in `TX:0` to `TX:9`.
    pub capture: bool,
    /// The operator is given the value before and after each transformation
    /// that changes it.
    pub multi_match: bool,
    /// What runs when the rule matches.
    pub actions: Actions,
    pub transformations: Vec<Transformation>,
    pub kind: RuleKind,
}

impl Rule {
    /// Builds a rule from its actions and its kind specific part. Without
    /// a `phase`, a rule is in the phase of the request headers. A
    /// `SecAction` is a rule alone, whatever its actions say.
    pub fn new(said: RuleActions, file_name: &str, line_number: usize, kind: RuleKind) -> Self {
        Rule {
            file_name: file_name.to_string(),
            line_number,
            id: said.id,
            phase: said.phase.unwrap_or(Phase::RequestHeaders),
            metadata: said.metadata,
            is_continued: said.chain && !matches!(kind, RuleKind::SecAction),
            capture: said.capture,
            multi_match: said.multi_match,
            actions: said.actions.into(),
            transformations: said.transformations,
            kind,
        }
    }

    /// The id as the logs write it: 0 for a rule without one.
    pub fn logged_id(&self) -> Id {
        self.id.unwrap_or(0)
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

    /// Whether the rule has the `block` action.
    pub fn has_block(&self) -> bool {
        self.actions.all().iter().any(|a| matches!(**a, RuleAction::Block))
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
        own.chain(ex.added_actions(self.id))
            .filter_map(|a| match &**a {
                RuleAction::XmlNs { prefix, uri } => Some((prefix.as_str(), uri.as_str())),
                _ => None,
            })
            .collect()
    }
}
