//! A rule: `SecRule`, `SecAction` or `SecRuleScript`, with its actions and
//! transformations, as the configuration gave it (`crate::eval` runs it).
//!
//! What the three have in common is [`Rule`]; what differs is its
//! [`RuleKind`]. The first rule of a chain owns the next one
//! ([`Rule::next_in_chain`]); a rule is not linked back to the one before
//! it ([`Rule::continues_chain`] says there is one), and the transaction
//! keeps the stack of chain ancestors during evaluation (the `RULE`
//! variable walks it).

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

use crate::actions::RuleAction;
use crate::actions::transformation::Transformation;
use crate::lua::Lua;
use crate::rule::sec_rule::SecRule;
use crate::transaction::Transaction;
use modsecurity_seclang::values::Phase;

/// Where a rule's message is logged from (`crate::eval`), which decides
/// whether the message is logged there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogPoint {
    /// A match of a `SecRule`: logs `multiMatch` rules.
    EachMatch,
    /// The end of a matching `SecRule`: logs the other rules, unless
    /// the rule is a chained child.
    RuleEnd,
    /// The end of a `SecAction`: logs a rule with a block action, or
    /// one to be logged that has a message.
    UnconditionalEnd,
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
    pub actions: Vec<RuleAction>,
    pub transformations: Vec<Transformation>,
}

impl RuleActions {
    /// Adds an action that runs when the rule matches.
    pub(crate) fn add(&mut self, action: RuleAction) {
        self.actions.push(action);
    }
}

/// A rule's place in a chain. With the `chain` action, the rule that comes
/// next in the configuration continues it; the first rule of a chain owns
/// the others.
#[derive(Debug, Default)]
struct Chain {
    /// The rule has the `chain` action.
    has_action: bool,
    /// The rule that continues it: `None` until the parser reads it, and
    /// for good when the configuration ends first (the chain then does not
    /// match).
    next: Option<Box<Rule>>,
    /// The rule continues another one (it is not the first of its chain).
    continues_another: bool,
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
    chain: Chain,

    actions: Actions,
    transformations: Vec<Transformation>,

    // Whether the rule has `capture`, `multiMatch` and `block` (the first
    // two are not kept with its actions).
    capture: bool,
    multi_match: bool,
    block: bool,

    kind: RuleKind,
}

impl Rule {
    /// Builds a rule from its actions and its kind specific part. Without
    /// a `phase`, a rule is in the phase of the request headers.
    pub fn new(actions: RuleActions, file_name: &str, line_number: usize, kind: RuleKind) -> Self {
        let RuleActions { id, phase, metadata, chain, actions, transformations } = actions;
        let mut r = Rule {
            file_name: file_name.to_string(),
            line_number,
            phase: phase.unwrap_or(Phase::RequestHeaders),
            rule_id: id,
            metadata,
            chain: Chain { has_action: chain, ..Default::default() },
            actions: Actions::default(),
            transformations,
            capture: false,
            multi_match: false,
            block: false,
            kind,
        };
        for a in actions {
            match a {
                RuleAction::Capture => r.capture = true,
                RuleAction::MultiMatch => r.multi_match = true,
                RuleAction::Block => {
                    r.block = true;
                    r.actions.add(a);
                }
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

    /// Whether the rule has the `chain` action: the rule that comes next
    /// in the configuration continues it.
    pub fn has_chain_action(&self) -> bool {
        self.chain.has_action
    }

    /// The rule that continues this one. `None` for a rule without the
    /// `chain` action, and for one with it that the configuration ended
    /// after (the chain then does not match).
    pub fn next_in_chain(&self) -> Option<&Rule> {
        self.chain.next.as_deref()
    }

    /// This rule and the rules that continue it.
    pub fn chain(&self) -> impl Iterator<Item = &Rule> {
        std::iter::successors(Some(self), |r| r.next_in_chain())
    }

    pub(crate) fn next_in_chain_mut(&mut self) -> Option<&mut Rule> {
        self.chain.next.as_deref_mut()
    }

    /// Whether the rule continues another one (it is not the first of its
    /// chain).
    pub fn continues_chain(&self) -> bool {
        self.chain.continues_another
    }

    /// Makes `next` the rule that continues this one.
    pub(crate) fn chain_to(&mut self, mut next: Rule) {
        next.chain.continues_another = true;
        self.chain.next = Some(Box::new(next));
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
        self.block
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
