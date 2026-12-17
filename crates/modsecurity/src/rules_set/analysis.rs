//! What a rule set does for every transaction: an analysis of its
//! [`Plan`].
//!
//! Part of what a rule set does has an answer that no request changes: a
//! rule that compares a `TX` variable the configuration set once (the
//! paranoia level of OWASP CRS), and the rules such a rule always skips.
//! [`analyze`] finds them. It walks the plan in the order of evaluation
//! (the phases in order, the steps of each in order) with what is known of
//! the `TX` collection at each point, and says of every rule whether it
//! always matches, never matches, is never evaluated, or depends on the
//! transaction ([`Outcome`]). `modsec-rules-check --analyze` prints its
//! [`Report`], and a plan is folded with it (`rules_set::plan`): the rules
//! that never match or are never evaluated are left out, and the ones that
//! always match are not evaluated. `docs/load-time-specialization.md` is
//! the design.
//!
//! # The abstract state
//!
//! For each key of `TX`, [`Value`]: absent, a known value, or unknown.
//! Keys compare ignoring ASCII case, as the collection does. At the start
//! every key is absent: only rules write `TX` (`setvar`, `capture`, the
//! flags of a failed regular expression and Lua), and the connector, before
//! the request headers phase. The keys it declared
//! (`RulesBuilder::declare_tx_vars`) are unknown at the start of the
//! connection phase and again at the start of the request headers phase
//! (the connector may set them after the connection phase). A transaction
//! whose connector sets another key the rules refer to
//! ([`Report::tx_keys`]) does not follow the folded steps
//! (`Plan::relies_on`).
//!
//! # What is claimed, and why it holds
//!
//! The claims are about a rule *when it is evaluated*:
//!
//! - [`Outcome::NeverMatches`]: the rule (its chain) does not match, and
//!   evaluating it changes nothing a rule or a log can see (but the debug
//!   log).
//! - [`Outcome::AlwaysMatches`]: it matches, what it does is exactly the
//!   `TX` writes and the skip listed (and what `pass` does, when it has
//!   one), and its message is not logged. The values of the writes are the
//!   same in every transaction: they are computed from keys that are known,
//!   and a key is known only when every path agrees on it.
//! - [`Outcome::Skipped`]: it is never evaluated.
//! - [`Outcome::Kept`]: nothing is claimed.
//!
//! The walk keeps a set of *paths*: the ways the evaluation may have come
//! to the current step, each with its own state. One is "evaluating"
//! (`live`); the others are skipping to a marker, counting a `skip`, or
//! have left the phase. The invariant is that every evaluation of every
//! transaction is, at each step, on one of the paths, with a `TX`
//! collection its state describes. A rule is decided on the state of the
//! live path; when no path is live no transaction evaluates the step,
//! which is `Skipped`.
//!
//! The phases walked are the ones a transaction evaluates
//! (`Phase::EVALUATED`): `Phase::Uri` is not (`Transaction::process_uri`
//! runs no rules; the phase has the markers only, and a `skipAfter` of the
//! connection phase is still pending when the request headers phase
//! starts).
//!
//! **Deciding a rule.** A rule is decided by running it on the state: each
//! target in order, the transformations, the real operator (with a
//! [`Context`] that has no transaction), and on each match the `setvar`s,
//! as `eval::sec_rule` does. That needs every target to be `TX:key` or
//! `&TX:key` with a known key, an operator whose result depends on the
//! value and a literal parameter only, and `setvar`s that write `TX` with
//! a literal key and a value made of text and `%{tx.key}` macros of known
//! keys. Anything else makes the rule `Kept`: another kind of target or
//! of operator, `multiMatch`, a match of a rule with `capture` (or of its
//! operator alone, when it is negated: it captures all the same), a
//! `SecRuleScript`, `t:urlDecodeUni` (it depends on `SecUnicodeMapFile`),
//! an operator that reports a failure. A chain is decided link by link,
//! each on the state the links before it left. A chain that stops at a
//! link that does not match is `NeverMatches` only when the links before
//! it wrote nothing.
//!
//! A rule that matches is `AlwaysMatches` only when the actions that run
//! on the match of its chain are from a closed list (`pass`, `log`,
//! `nolog`, `auditlog`, `noauditlog`, `tag`, `msg`, `logdata`, `skip`,
//! `skipAfter`) and the logging ones of its first rule leave both switches
//! of the message off (a `nolog` with no `log` or `auditlog` after it), so
//! that no message is reported. `severity` is not in the list: it raises
//! `HIGHEST_SEVERITY`.
//!
//! **A kept rule** may match or not, and its `setvar`s may run on any
//! match: every key it may write becomes unknown (a key with macros: every
//! key that starts with its literal prefix; `capture`: `0` to `9`). The
//! two regular expression flags are never known. If it has a `skipAfter`
//! or a `skip`, the evaluation goes on both ways: the live path, and a
//! path that skips. A path joins the live one where its skip ends, and a
//! key stays known there only when both agree.
//!
//! **Lua** (`SecRuleScript`, `exec`, `@inspectFile`) can write any key:
//! every key is unknown after such a rule.
//!
//! **`allow`** stops the evaluation up to the end of a phase or of
//! several. After a kept rule that has one, the simple and sound choice is
//! made: every key is unknown for the rest of the walk and the live path
//! stays (no rule is `Skipped` any more), because the transaction that
//! was allowed comes back without having seen the rules in between.
//!
//! **A phase that ends early.** A disruptive action ends its phase
//! (`eval::phase`), and while an intervention is pending a later phase
//! runs one rule and ends. A rule that is evaluated only is when the
//! phase did not end before it, so within a phase nothing changes. The
//! next phase however may start from the state after any rule that was
//! evaluated. From the first kept rule that may disrupt (`deny`, `drop`,
//! `redirect`, `block`), and from the request body phase on (a body limit
//! that rejects is an intervention no rule made), every evaluated rule
//! leaves a path that ends the phase there, with its `skipAfter` marker
//! if it set one. Those paths join the next phase as `eval::phase` has
//! them: skipping to the marker when the phase that ended has it, live
//! otherwise.
//!
//! **Skips** follow `eval::phase` exactly: a `skipAfter` whose marker is in
//! the phase it is pending at the end of carries into the next phase,
//! another one ends with the phase; a `skip` ends with its phase and
//! counts the rules a directive removed; a marker does not count.
//!
//! **Rules removed while a transaction runs.** `ctl:ruleRemoveById` and
//! `ctl:ruleRemoveByTag` remove rules for the rest of a transaction. The
//! walk collects them as it meets them (one that is never evaluated
//! removes nothing; one can only remove what comes after it). A rule that
//! one of them may name ([`RuleReport::removable`]) and that always
//! matches is evaluated or not: both ways are followed, one with its
//! writes and its skip, one without. The path without knows which removals
//! it exists by (one of them has run), and a rule that all of those remove
//! is not evaluated on it. This is what OWASP CRS needs: its
//! `ctl:ruleRemoveByTag=OWASP_CRS` names every paranoia check, and every
//! rule a check skips has that tag too, so whether the check ran or was
//! removed, they are not evaluated. A removed rule that never matches is
//! the same as one that ran. `ctl:ruleRemoveTargetById` and `...ByTag`
//! naming a `TX` target make the rules they may name `Kept`; with other
//! targets, and `ctl:ruleEngine`, they change nothing here: a rule that is
//! decided has `TX` targets only and no disruptive action but `pass`.
//!
//! **Scores removed.** A rule whose scores `SecRemoveScoreById` or
//! `SecRemoveScoreByTag` removes, or that a `ctl:removeScoreById` met
//! before it may name, and that sets a score, is `Kept`: the audit log
//! names it when it matches (`score_removals`), which a folded step would
//! not do, and the `TX` keys it writes are unknown after it.
//!
//! # What is assumed
//!
//! - **The phases run in order, each once, and none is left out before a
//!   later one runs.** A server that skips the request body phase and runs
//!   the response phases (nginx when a `return` answers the request) would
//!   find `TX` without what the skipped phase wrote.
//!   `Transaction::evaluate_phase` checks it before it follows the folded
//!   steps of a plan.
//! - **No intervention is pending when a phase starts**, for the claim
//!   that evaluating a rule that never matches changes nothing. With one
//!   pending, the phase ends after the first rule it evaluates, matching
//!   or not: without that rule it is the next one. The folded steps of a
//!   plan are not followed in such a phase
//!   (`Transaction::evaluate_phase`).
//! - **`pass` is not followed.** It drops a pending intervention when the
//!   rule engine is `On` (`actions::disruptive::pass`), which changes no
//!   claim made here. An always matching rule says whether it has one
//!   (`Outcome::AlwaysMatches::pass`), for a plan that folds it.
//! - **The debug log** of a decided rule is not kept: a rule set whose
//!   debug log shows the rules being evaluated is not folded.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::RangeInclusive;

use modsecurity_codec::cnum::atoll;
use modsecurity_native::regex::MatchError;
use modsecurity_operators::{Context, Param};

use crate::actions::ctl::Change;
use crate::actions::rule_action::RuleAction;
use crate::actions::set_var::{Destination, SetVar, SetVarOperation};
use crate::actions::transformation::Transformation;
use crate::operators::operator::Operator;
use crate::phases::Phase;
use crate::rule::sec_rule::SecRule;
use crate::rule::{Id, Rule, RuleKind};
use crate::rules_set::Rules;
use crate::rules_set::plan::{Link, Plan, Step};
use crate::rules_set::properties::RulesSetProperties;
use crate::run_time_string::{Part, RunTimeString};
use crate::variables::variable::{TxRead, Variable};

#[cfg(test)]
pub(crate) mod tests;

/// What is known of a key of `TX` at a point of the evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// The key has no value.
    Absent,
    /// The key has this value.
    Is(Vec<u8>),
    /// It depends on the transaction.
    Unknown,
}

/// What is known of `TX`: a [`Value`] for every key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TxState {
    /// The keys something is said of, in lower case.
    keys: BTreeMap<Vec<u8>, Value>,
    /// A key that is not in `keys` is unknown when it starts with one of
    /// these (in lower case; the empty prefix is every key), absent
    /// otherwise.
    unknown_prefixes: Vec<Vec<u8>>,
}

impl TxState {
    /// Every key unknown.
    fn unknown() -> Self {
        TxState { keys: BTreeMap::new(), unknown_prefixes: vec![Vec::new()] }
    }

    fn get(&self, key: &[u8]) -> Value {
        let key = key.to_ascii_lowercase();
        // A regular expression that fails sets these, in any rule.
        if key == b"msc_pcre_error" || key == b"msc_pcre_limits_exceeded" {
            return Value::Unknown;
        }
        match self.keys.get(&key) {
            Some(value) => value.clone(),
            None if self.unknown_prefixes.iter().any(|prefix| key.starts_with(prefix)) => Value::Unknown,
            None => Value::Absent,
        }
    }

    fn set(&mut self, key: &[u8], value: Value) {
        self.keys.insert(key.to_ascii_lowercase(), value);
    }

    /// Makes every key that starts with `prefix` unknown.
    fn forget_prefix(&mut self, prefix: &[u8]) {
        let prefix = prefix.to_ascii_lowercase();
        self.keys.retain(|key, _| !key.starts_with(&prefix));
        if !self.unknown_prefixes.iter().any(|known| prefix.starts_with(known)) {
            self.unknown_prefixes.retain(|other| !other.starts_with(&prefix));
            self.unknown_prefixes.push(prefix);
        }
    }

    /// Makes every key the rules of `chain` may write unknown: they may
    /// match or not.
    fn forget_writes(&mut self, chain: &[RuleLink<'_>]) {
        for &(rule, link) in chain {
            for key in set_vars((rule, link)).filter(|s| s.destination() == Destination::Tx).map(SetVar::key) {
                match key.contains_macro() {
                    true => self.forget_prefix(key.literal_prefix()),
                    false => self.set(key.literal_prefix(), Value::Unknown),
                }
            }
            if rule.has_capture() {
                for group in b'0'..=b'9' {
                    self.set(&[group], Value::Unknown);
                }
            }
        }
    }

    /// Keeps what holds in `self` and in `other`: a key stays known when
    /// both say the same of it.
    fn join(&mut self, other: &TxState) {
        let keys: BTreeSet<&Vec<u8>> = self.keys.keys().chain(other.keys.keys()).collect();
        let joined = keys
            .into_iter()
            .map(|key| {
                let (a, b) = (self.get(key), other.get(key));
                (key.clone(), if a == b { a } else { Value::Unknown })
            })
            .collect();
        self.keys = joined;
        for prefix in &other.unknown_prefixes {
            if !self.unknown_prefixes.iter().any(|known| prefix.starts_with(known)) {
                self.unknown_prefixes.push(prefix.clone());
            }
        }
    }
}

/// A rule, as a report names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRef {
    pub file: String,
    pub line: usize,
    pub id: Option<Id>,
}

impl RuleRef {
    fn of(rule: &Rule) -> Self {
        RuleRef { file: rule.file_name().to_string(), line: rule.line_number(), id: rule.id() }
    }
}

impl fmt::Display for RuleRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.id {
            Some(id) => write!(f, "rule {id} ({}:{})", self.file, self.line),
            None => write!(f, "rule at {}:{}", self.file, self.line),
        }
    }
}

/// A write of an always matching rule to `TX`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Write {
    /// The key, as the rule writes it.
    pub key: Vec<u8>,
    /// The value the key gets; `None` when the rule removes the key.
    pub value: Option<Vec<u8>>,
}

/// What a rule does whenever it is evaluated (see the module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It depends on the transaction.
    Kept,
    /// It does not match.
    NeverMatches,
    /// It matches, and all it does is this.
    AlwaysMatches {
        /// Its writes to `TX`, in order.
        writes: Vec<Write>,
        /// Its `skipAfter` marker.
        skip_after: Option<String>,
        /// The count of its `skip` (0 without one).
        skip: usize,
        /// It has a `pass`, which drops a pending intervention when the
        /// rule engine is `On`.
        pass: bool,
    },
    /// It is never evaluated: an always matching rule skips it, or a
    /// `ctl` action has removed it whenever the evaluation reaches it.
    Skipped,
}

/// A rule of a phase and what the analysis says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleReport {
    pub rule: RuleRef,
    pub outcome: Outcome,
    /// A `ctl:ruleRemoveById` or `ctl:ruleRemoveByTag` that may have run
    /// before the rule names it: the outcome holds when it is evaluated,
    /// and it is not always.
    pub removable: bool,
}

/// How many rules of each kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub kept: usize,
    pub never_matches: usize,
    pub always_matches: usize,
    pub skipped: usize,
    /// Rules a directive removed (`SecRuleRemoveById`, ...).
    pub removed: usize,
}

impl Totals {
    fn count(&mut self, outcome: &Outcome) {
        match outcome {
            Outcome::Kept => self.kept += 1,
            Outcome::NeverMatches => self.never_matches += 1,
            Outcome::AlwaysMatches { .. } => self.always_matches += 1,
            Outcome::Skipped => self.skipped += 1,
        }
    }

    fn add(&mut self, other: &Totals) {
        self.kept += other.kept;
        self.never_matches += other.never_matches;
        self.always_matches += other.always_matches;
        self.skipped += other.skipped;
        self.removed += other.removed;
    }

    /// The rules counted.
    pub fn rules(&self) -> usize {
        self.kept + self.never_matches + self.always_matches + self.skipped + self.removed
    }
}

impl fmt::Display for Totals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} rules: {} kept, {} never match, {} always match, {} never evaluated",
            self.rules(),
            self.kept,
            self.never_matches,
            self.always_matches,
            self.skipped
        )?;
        if self.removed > 0 {
            write!(f, ", {} removed by a directive", self.removed)?;
        }
        Ok(())
    }
}

/// The rules of one phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseReport {
    pub phase: Phase,
    /// The rules that run (not the ones a directive removed), in order.
    pub rules: Vec<RuleReport>,
    pub totals: Totals,
}

/// Why a rule never runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeverRuns {
    /// It is never evaluated ([`Outcome::Skipped`]).
    Skipped,
    /// Its condition is always false ([`Outcome::NeverMatches`]).
    NeverMatches,
}

/// Something a rule author may want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lint {
    /// The rule can never run.
    NeverRuns { rule: RuleRef, reason: NeverRuns },
    /// `TX:key` is read (as a target or a macro) and no rule writes it.
    /// `rule` is the first that reads it, of `readers`.
    UnwrittenTx { key: String, rule: RuleRef, readers: usize },
    /// The marker of a `skipAfter` is in no phase.
    UnknownMarker { marker: String, rule: RuleRef },
    /// The rule has `chain` and no rule continues it: it never matches.
    OpenChain { rule: RuleRef },
}

impl fmt::Display for Lint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Lint::NeverRuns { rule, reason: NeverRuns::Skipped } => {
                write!(f, "{rule} is never evaluated: a rule before it always skips it")
            }
            Lint::NeverRuns { rule, reason: NeverRuns::NeverMatches } => write!(f, "{rule} never matches"),
            Lint::UnwrittenTx { key, rule, readers } => {
                write!(f, "TX:{key} is read and no rule writes it: {rule}")?;
                match readers - 1 {
                    0 => Ok(()),
                    others => write!(f, " and {others} more"),
                }
            }
            Lint::UnknownMarker { marker, rule } => {
                write!(f, "{rule} skips after {marker}: there is no such SecMarker")
            }
            Lint::OpenChain { rule } => write!(f, "{rule} has `chain' and no rule continues it"),
        }
    }
}

/// What [`analyze`] found.
#[derive(Debug, Clone)]
pub struct Report {
    /// The phases, in the order they run.
    pub phases: Vec<PhaseReport>,
    pub lints: Vec<Lint>,
    /// What is known of `TX` after the last phase.
    end: TxState,
    /// The `TX` keys the rules name (read, in a macro, or written), in
    /// lower case: those whose state at the start the outcomes may depend
    /// on.
    pub(crate) tx_keys: BTreeSet<Vec<u8>>,
}

impl Report {
    /// The totals of all the phases.
    pub fn totals(&self) -> Totals {
        let mut all = Totals::default();
        for phase in &self.phases {
            all.add(&phase.totals);
        }
        all
    }

    /// What is known of `TX:key` after the last phase.
    pub fn final_value(&self, key: &[u8]) -> Value {
        self.end.get(key)
    }

    /// The report of the rule `id`.
    pub fn rule(&self, id: Id) -> Option<&RuleReport> {
        self.phases.iter().flat_map(|phase| &phase.rules).find(|report| report.rule.id == Some(id))
    }
}

/// The totals of each phase that has rules and of all, then the lints.
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for phase in self.phases.iter().filter(|phase| phase.totals.rules() > 0) {
            writeln!(f, "phase {} ({:?}): {}", phase.phase.number(), phase.phase, phase.totals)?;
        }
        writeln!(f, "all phases: {}", self.totals())?;
        for lint in &self.lints {
            writeln!(f, "{lint}")?;
        }
        Ok(())
    }
}

/// Analyses the plan of `rules`.
pub fn analyze(rules: &Rules) -> Report {
    analyze_plan(rules.plan(), &rules.properties, &rules.declared_tx_vars)
}

/// Analyses `plan`, the plan of rules with `properties` for which the
/// connector sets the `TX` keys `declared`.
pub(crate) fn analyze_plan(
    plan: &Plan,
    properties: &RulesSetProperties,
    declared: &std::collections::BTreeSet<Vec<u8>>,
) -> Report {
    let pcre_match_limit = properties.settings.pcre_match_limit.and_then(std::num::NonZeroU32::new);
    let mut walk = Walk {
        pcre_match_limit,
        removals: Vec::new(),
        live: Some(Config { tx: TxState::default(), only_if: None }),
        declared,
        skipping: Vec::new(),
        ended: Vec::new(),
        interceptable: false,
        allowed: false,
    };
    let phases: Vec<PhaseReport> = Phase::ALL
        .iter()
        .map(|&phase| match Phase::EVALUATED.contains(&phase) {
            true => walk.phase(phase, plan.for_phase(phase)),
            false => PhaseReport { phase, rules: Vec::new(), totals: Totals::default() },
        })
        .collect();
    // Wherever the evaluation is at the end.
    let mut end = walk.live.take();
    for path in walk.skipping.drain(..) {
        join_into(&mut end, path.config);
    }
    let end = end.map_or_else(TxState::unknown, |config| config.tx);

    let mut lints = Vec::new();
    for report in phases.iter().flat_map(|phase| &phase.rules) {
        let reason = match report.outcome {
            Outcome::Skipped => NeverRuns::Skipped,
            Outcome::NeverMatches => NeverRuns::NeverMatches,
            _ => continue,
        };
        lints.push(Lint::NeverRuns { rule: report.rule.clone(), reason });
    }
    lints.extend(lint_chains(plan));
    let tx_use = TxUse::of(plan);
    lints.extend(tx_use.unwritten());
    Report { phases, lints, end, tx_keys: tx_use.keys() }
}

/// A rule of a chain with its plan.
type RuleLink<'a> = (&'a Rule, &'a Link);

/// The rules of the chain of `rule`, each with its plan.
fn links<'a>(rule: &'a Rule, chain: &'a [Link]) -> Vec<RuleLink<'a>> {
    rule.chain().zip(chain).collect()
}

/// The actions that run when the chain of a rule matched, with what the
/// rule set adds, but the tags: the ones of `SecDefaultAction`, of
/// `SecRuleUpdateActionById`, then the rule's own that the latter do not
/// replace (as `eval::actions::run_actions_on_chain_match` runs them).
fn on_chain_match<'a>((rule, link): RuleLink<'a>) -> impl Iterator<Item = &'a RuleAction> {
    let added = link.default_actions.iter().chain(&link.update_actions).map(|a| &**a);
    added.chain(link.own_actions(rule))
}

/// The `setvar`s that run on every match of a rule, in the order they run
/// (all of them: a rule whose scores may be removed is not decided).
fn set_vars<'a>((rule, link): RuleLink<'a>) -> impl Iterator<Item = &'a SetVar> {
    link.set_vars(rule)
}

/// A `ctl` action that removes rules, or `TX` targets of rules, while a
/// transaction runs.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Removal {
    /// `ctl:ruleRemoveById`.
    Ids(RangeInclusive<Id>),
    /// `ctl:ruleRemoveByTag`.
    Tag(String),
    /// `ctl:ruleRemoveTargetById` with a target of `TX`.
    TargetsOfId(Id),
    /// `ctl:ruleRemoveTargetByTag` with a target of `TX`.
    TargetsOfTag(String),
    /// `ctl:removeScoreById`.
    ScoresOfIds(RangeInclusive<Id>),
}

/// Whether `rule` has the tag `name` in every transaction, as
/// `Rule::has_expanded_tag` finds it.
fn has_tag(rule: &Rule, name: &str) -> bool {
    rule.actions().tags().any(|tag| !tag.string.contains_macro() && *tag.string.text() == *name.as_bytes())
}

/// Whether `rule` has the tag `name` in some transaction: one with macros
/// may be any name.
fn may_have_tag(rule: &Rule, name: &str) -> bool {
    has_tag(rule, name) || rule.actions().tags().any(|tag| tag.string.contains_macro())
}

impl Removal {
    /// The removals of the `ctl` actions of a rule.
    fn of(chain: &[RuleLink<'_>]) -> Vec<Removal> {
        let mut removals = Vec::new();
        let names_tx = |target: &str| target.get(..2).is_some_and(|c| c.eq_ignore_ascii_case("tx"));
        for a in chain.iter().flat_map(|&link| on_chain_match(link)) {
            let RuleAction::Ctl(ctl) = a else { continue };
            match ctl.change() {
                Change::RemoveById(ranges) => removals.extend(ranges.iter().cloned().map(Removal::Ids)),
                Change::RemoveByTag(tag) => removals.push(Removal::Tag(tag.clone())),
                Change::RemoveTargetById(id, target) if names_tx(target) => removals.push(Removal::TargetsOfId(*id)),
                Change::RemoveTargetByTag(tag, target) if names_tx(target) => {
                    removals.push(Removal::TargetsOfTag(tag.clone()))
                }
                Change::RemoveScoreById(ranges) => removals.extend(ranges.iter().cloned().map(Removal::ScoresOfIds)),
                _ => {}
            }
        }
        removals
    }

    /// Whether it removes the rule `first` (the first of its chain) in
    /// every transaction it ran in, as `eval::phase` asks.
    fn removes(&self, first: &Rule) -> bool {
        match self {
            Removal::Ids(ids) => first.id().is_some_and(|id| ids.contains(&id)),
            Removal::Tag(tag) => has_tag(first, tag),
            Removal::TargetsOfId(_) | Removal::TargetsOfTag(_) | Removal::ScoresOfIds(_) => false,
        }
    }

    /// Whether it removes the rule `first` in some transaction.
    fn may_remove(&self, first: &Rule) -> bool {
        self.removes(first) || matches!(self, Removal::Tag(tag) if may_have_tag(first, tag))
    }

    /// Whether it may remove a target of a rule of `chain`.
    fn removes_targets(&self, chain: &[RuleLink<'_>]) -> bool {
        match self {
            Removal::TargetsOfId(id) => chain.iter().any(|(rule, _)| rule.id() == Some(*id)),
            Removal::TargetsOfTag(tag) => chain.iter().any(|(rule, _)| may_have_tag(rule, tag)),
            Removal::Ids(_) | Removal::Tag(_) | Removal::ScoresOfIds(_) => false,
        }
    }

    /// Whether it may remove the scores the chain sets.
    fn removes_scores(&self, chain: &[RuleLink<'_>]) -> bool {
        match self {
            Removal::ScoresOfIds(ids) => {
                chain.iter().any(|(_, link)| link.score.set && link.score.id.is_some_and(|id| ids.contains(&id)))
            }
            _ => false,
        }
    }
}

/// The count of the `skip` of `rule` (0 without one), whose chain has the
/// plan `chain`.
pub(crate) fn skip_count(rule: &Rule, chain: &[Link]) -> usize {
    Effects::of(&links(rule, chain)).skip
}

/// What a rule may do to the evaluation when its chain matches.
struct Effects<'a> {
    /// It may run Lua.
    lua: bool,
    /// It has an `allow`.
    allow: bool,
    /// It may interrupt the transaction.
    disrupts: bool,
    /// The marker it skips after: of the `skipAfter`s of its chain, the
    /// one that runs last.
    skip_after: Option<&'a str>,
    /// The count of the `skip` that runs last.
    skip: usize,
    /// It has a `pass`.
    pass: bool,
}

impl<'a> Effects<'a> {
    fn of(chain: &[RuleLink<'a>]) -> Self {
        let mut effects = Effects { lua: false, allow: false, disrupts: false, skip_after: None, skip: 0, pass: false };
        for &(rule, _) in chain {
            let inspects_file = rule.as_sec_rule().is_some_and(|r| matches!(r.operator.op, Operator::InspectFile(_)));
            effects.lua |= inspects_file || matches!(rule.kind(), RuleKind::SecRuleScript(_));
        }
        // The actions of the last rule of the chain run first.
        for &link in chain.iter().rev() {
            for a in on_chain_match(link) {
                match a {
                    RuleAction::Exec(_) => effects.lua = true,
                    RuleAction::Allow(_) => effects.allow = true,
                    RuleAction::SkipAfter(skip_after) => effects.skip_after = Some(skip_after.marker()),
                    RuleAction::Skip(skip) => effects.skip = skip.count(),
                    // `block` is the disruptive action of `SecDefaultAction`.
                    RuleAction::Block(_) => {
                        effects.disrupts = true;
                        effects.allow |= link.1.block_actions.iter().any(|a| matches!(**a, RuleAction::Allow(_)));
                    }
                    RuleAction::Pass(_) => effects.pass = true,
                    a if a.is_disruptive() => effects.disrupts = true,
                    _ => {}
                }
            }
        }
        effects
    }
}

/// A rule cannot be decided.
struct Undecidable;

/// What an operator is given to decide a rule without a transaction: its
/// literal parameter, and nothing to write to. `failed` is set when the
/// operator reports something a transaction would record.
struct Constant {
    pcre_match_limit: Option<std::num::NonZeroU32>,
    /// The rule has `capture`: what the operator captures is recorded.
    captures: bool,
    failed: bool,
}

impl crate::DebugSink for Constant {
    fn debug_enabled(&self, _level: u8) -> bool {
        false
    }

    fn debug(&self, _level: u8, _message: &str) {}
}

impl Context for Constant {
    fn param<'p>(&self, param: &'p Param) -> Cow<'p, [u8]> {
        Cow::Borrowed(&param.literal)
    }

    fn captures(&self) -> bool {
        self.captures
    }

    fn set_capture(&mut self, _group: usize, _value: &[u8]) {
        self.failed = true;
    }

    fn offset(&mut self, _offset: usize, _len: usize) {}

    fn geo_db(&self) -> Option<std::sync::Arc<modsecurity_operators::geo_lookup::GeoDb>> {
        None
    }

    fn asn_db(&self) -> Option<std::sync::Arc<modsecurity_operators::geo_lookup::GeoDb>> {
        None
    }

    fn set_geo(&mut self, _name: &[u8], _value: &[u8]) {
        self.failed = true;
    }

    fn pcre_match_limit(&self) -> Option<std::num::NonZeroU32> {
        self.pcre_match_limit
    }

    fn regex_compile_error(&mut self, _pattern: &str) {
        self.failed = true;
    }

    fn regex_search_error(&mut self, _pattern: &str, _error: MatchError, _op_name: &str) {
        self.failed = true;
    }

    fn httpbl_key(&self) -> &[u8] {
        b""
    }

    #[cfg(feature = "libxml2")]
    fn xml_document(&self) -> Option<(&modsecurity_native::libxml2::Document, bool)> {
        None
    }
}

/// `string` in a transaction whose `TX` is `tx`, when it is made of text
/// and `%{tx.key}` macros of known keys.
fn expand(string: &RunTimeString, tx: &TxState) -> Result<Vec<u8>, Undecidable> {
    let mut expanded = Vec::new();
    for part in string.parts() {
        match part {
            Part::Text(text) => expanded.extend_from_slice(text),
            // A macro of a variable without a value gives nothing.
            Part::Macro(variable) => expanded.extend(known_value(variable, tx)?.unwrap_or_default()),
        }
    }
    Ok(expanded)
}

/// The value `variable` (`TX:key` or `&TX:key`) has in `tx`; `None` when
/// it has none (`TX:key` of an absent key).
fn known_value(variable: &Variable, tx: &TxState) -> Result<Option<Vec<u8>>, Undecidable> {
    if variable.has_key_exclusions() {
        return Err(Undecidable);
    }
    let (key, count) = match variable.tx_read() {
        Some(TxRead::Value(key)) => (key, false),
        Some(TxRead::Count(key)) => (key, true),
        None => return Err(Undecidable),
    };
    // `TX:` with an empty key is the whole collection.
    if key.is_empty() {
        return Err(Undecidable);
    }
    match (tx.get(key.as_bytes()), count) {
        (Value::Unknown, _) => Err(Undecidable),
        (Value::Absent, false) => Ok(None),
        (Value::Is(value), false) => Ok(Some(value)),
        (Value::Absent, true) => Ok(Some(b"0".to_vec())),
        (Value::Is(_), true) => Ok(Some(b"1".to_vec())),
    }
}

/// Runs `set_var` on `tx` as `SetVar::evaluate` does on a transaction, when
/// it writes `TX` with a literal key and a value [`expand`] gives.
fn fold_set_var(set_var: &SetVar, tx: &mut TxState) -> Result<Write, Undecidable> {
    let key = set_var.key();
    if set_var.destination() != Destination::Tx || key.contains_macro() || key.literal_prefix().is_empty() {
        return Err(Undecidable);
    }
    let key = key.literal_prefix();
    let value = match set_var.operation() {
        SetVarOperation::Set(value) => Some(expand(value, tx)?),
        SetVarOperation::SetToOne => Some(b"1".to_vec()),
        SetVarOperation::Unset => None,
        SetVarOperation::Add(operand) | SetVarOperation::Subtract(operand) => {
            let amount = atoll(&expand(operand, tx)?);
            let current = match tx.get(key) {
                Value::Unknown => return Err(Undecidable),
                Value::Absent => 0,
                Value::Is(value) => atoll(&value),
            };
            let result = match set_var.operation() {
                SetVarOperation::Add(_) => current.saturating_add(amount),
                _ => current.saturating_sub(amount),
            };
            Some(result.to_string().into_bytes())
        }
    };
    tx.set(key, value.clone().map_or(Value::Absent, Value::Is));
    Ok(Write { key: key.to_vec(), value })
}

/// The operator of `sec_rule` when a rule can be decided with it: one
/// whose result depends on the value only, with a parameter without macros.
fn constant_operator(sec_rule: &SecRule) -> Result<&dyn modsecurity_operators::Operator, Undecidable> {
    let operator = &sec_rule.operator;
    match &operator.op {
        Operator::Matcher(op)
            if op.depends_on_value_only() && !operator.param.as_ref().is_some_and(RunTimeString::contains_macro) =>
        {
            Ok(&**op)
        }
        _ => Err(Undecidable),
    }
}

/// Whether the actions that run when the chain matched do nothing but
/// what an [`Outcome::AlwaysMatches`] says, and no message is saved.
fn actions_fold(chain: &[RuleLink<'_>]) -> bool {
    let foldable = |a: &RuleAction| {
        matches!(
            a,
            RuleAction::Pass(_)
                | RuleAction::Logging(_)
                | RuleAction::Msg(_)
                | RuleAction::LogData(_)
                | RuleAction::Skip(_)
                | RuleAction::SkipAfter(_)
        ) || matches!(a, RuleAction::Ctl(c) if *c.change() == Change::ForceRequestBodyVariable)
    };
    if !chain.iter().all(|&link| on_chain_match(link).all(foldable)) {
        return false;
    }
    // The message is the first rule's to log (`eval::rule::log`), after
    // its own actions, which run last: they decide the two switches of
    // the message (the server log and the audit log), and no message is
    // reported when both end off. (A switch they do not set is as the
    // chained rules left it, or on, or for the server log as the audit
    // log's: the rule is kept, and whether it logs then depends on its
    // kind and its `msg`.)
    let (mut server_log, mut audit_log) = (None, None);
    for a in on_chain_match(chain[0]) {
        if let RuleAction::Logging(a) = a {
            server_log = a.server_log().or(server_log);
            audit_log = Some(a.audit_log());
        }
    }
    (server_log, audit_log) == (Some(false), Some(false))
}

/// What is known where the evaluation may be: the `TX` collection, and
/// when this is only reached because a rule was removed, the removals it
/// may have been removed by (positions in `Walk::removals`): one of them
/// has run.
#[derive(Debug, Clone, Default)]
struct Config {
    tx: TxState,
    only_if: Option<BTreeSet<usize>>,
}

impl Config {
    fn join(&mut self, other: Config) {
        self.tx.join(&other.tx);
        self.only_if = match (self.only_if.take(), other.only_if) {
            (Some(mut a), Some(b)) => {
                a.extend(b);
                Some(a)
            }
            _ => None,
        };
    }
}

/// Adds `config` to what `to` may be.
fn join_into(to: &mut Option<Config>, config: Config) {
    match to {
        Some(known) => known.join(config),
        None => *to = Some(config),
    }
}

/// A way the evaluation may be at a step without evaluating it: skipping
/// to the marker `skip_after` (which comes first, as in `eval::phase`),
/// then `skip` more rules. Without either it goes on with the next step.
#[derive(Debug, Clone)]
struct Path {
    skip_after: Option<String>,
    skip: usize,
    config: Config,
}

impl Path {
    /// Whether the path skips nothing more: it goes on with the next step.
    fn has_landed(&self) -> bool {
        self.skip_after.is_none() && self.skip == 0
    }
}

/// Adds `path` to `paths`: paths that skip alike are one.
fn add_path(paths: &mut Vec<Path>, path: Path) {
    match paths.iter_mut().find(|p| p.skip_after == path.skip_after && p.skip == path.skip) {
        Some(same) => same.config.join(path.config),
        None => paths.push(path),
    }
}

/// The walk of a plan (see the module).
struct Walk<'a> {
    /// The keys the connector may set before the request headers phase
    /// (`RulesBuilder::declare_tx_vars`), in lower case.
    declared: &'a BTreeSet<Vec<u8>>,
    pcre_match_limit: Option<std::num::NonZeroU32>,
    /// The `ctl` removals of the rules evaluated so far.
    removals: Vec<Removal>,
    /// The evaluation, when it may be evaluating the current step.
    live: Option<Config>,
    /// The ways it may be skipping it.
    skipping: Vec<Path>,
    /// The ways it may have left the current phase early (`skip` is 0).
    ended: Vec<Path>,
    /// A phase may end after any rule: an intervention may be pending.
    interceptable: bool,
    /// A kept rule with `allow` was evaluated: nothing is known any more.
    allowed: bool,
}

impl Walk<'_> {
    fn phase(&mut self, phase: Phase, steps: &[Step]) -> PhaseReport {
        // The connector sets its keys before the request headers phase, so
        // before or after the connection phase: the rules of either may
        // find any value there.
        if matches!(phase, Phase::Connection | Phase::RequestHeaders) {
            let configs = self
                .live
                .iter_mut()
                .chain(self.skipping.iter_mut().chain(&mut self.ended).map(|path| &mut path.config));
            for config in configs {
                for key in self.declared {
                    config.tx.set(key, Value::Unknown);
                }
            }
        }
        // A request body over its limit may have been rejected.
        self.interceptable |= phase >= Phase::RequestBody;
        let mut rules = Vec::new();
        let mut totals = Totals::default();
        for step in steps {
            let (rule, chain) = match step {
                Step::Marker { name } => {
                    for path in &mut self.skipping {
                        if path.skip_after.as_deref() == Some(name.as_str()) {
                            path.skip_after = None;
                        }
                    }
                    self.land();
                    continue;
                }
                Step::Rule { rule, chain } => (&**rule, Some(chain)),
                Step::Removed { rule, .. } => (&**rule, None),
                // Among the folded steps only, which are made from this walk.
                Step::Assign { .. } => continue,
            };
            // A `skip` counts the rule, removed by a directive or not.
            for path in self.skipping.iter_mut().filter(|path| path.skip_after.is_none()) {
                path.skip -= 1;
            }
            match chain {
                None => totals.removed += 1,
                Some(chain) => {
                    let report = self.step(rule, &links(rule, chain));
                    totals.count(&report.outcome);
                    rules.push(report);
                }
            }
            self.land();
            if self.allowed {
                self.live = Some(Config { tx: TxState::unknown(), only_if: None });
            }
        }

        // The end of the phase, as in `eval::phase`: a `skip` ends, and a
        // `skipAfter` too unless its marker is in this phase.
        let has_marker =
            |name: &str| steps.iter().any(|step| matches!(step, Step::Marker { name: marker } if marker == name));
        let paths: Vec<Path> = self.skipping.drain(..).chain(self.ended.drain(..)).collect();
        for mut path in paths {
            path.skip = 0;
            if path.skip_after.as_deref().is_some_and(|marker| !has_marker(marker)) {
                path.skip_after = None;
            }
            match path.skip_after {
                Some(_) => add_path(&mut self.skipping, path),
                None => join_into(&mut self.live, path.config),
            }
        }
        PhaseReport { phase, rules, totals }
    }

    /// The paths whose skip ended go on with the next step.
    fn land(&mut self) {
        let (landed, skipping) = self.skipping.drain(..).partition(Path::has_landed);
        self.skipping = skipping;
        for path in Vec::<Path>::into_iter(landed) {
            join_into(&mut self.live, path.config);
        }
    }

    /// A rule that runs: what it does, and where the evaluation may be
    /// after it.
    fn step(&mut self, rule: &Rule, chain: &[RuleLink<'_>]) -> RuleReport {
        let may_remove: BTreeSet<usize> =
            (0..self.removals.len()).filter(|&i| self.removals[i].may_remove(rule)).collect();
        let removable = !may_remove.is_empty();
        let report = |outcome| RuleReport { rule: RuleRef::of(rule), outcome, removable };

        let Some(config) = self.live.take() else {
            return report(Outcome::Skipped);
        };
        // The evaluation is only here because one of these removals ran,
        // and each of them removes this rule.
        if let Some(only_if) = &config.only_if
            && only_if.iter().all(|&i| self.removals[i].removes(rule))
        {
            self.live = Some(config);
            return report(Outcome::Skipped);
        }

        let effects = Effects::of(chain);
        let targets_removable = self.removals.iter().any(|removal| removal.removes_targets(chain));
        // What a rule whose scores are removed does is not just its writes:
        // the audit log names it (`score_removals`).
        let scores_removed = chain.iter().any(|(_, link)| link.score.set && link.score.removed)
            || self.removals.iter().any(|removal| removal.removes_scores(chain));
        let mut after = config.tx.clone();
        let mut writes = Vec::new();
        let decided = match targets_removable || scores_removed {
            true => Err(Undecidable),
            false => self.run(chain, &mut after, &mut writes),
        };
        let skips =
            |config: Config| Path { skip_after: effects.skip_after.map(str::to_string), skip: effects.skip, config };
        let goes_on = |config: Config| Path { skip_after: None, skip: 0, config };

        let (outcome, paths) = match decided {
            // Not evaluating it is the same.
            Ok(false) if writes.is_empty() => (Outcome::NeverMatches, vec![goes_on(config)]),
            Ok(true) if actions_fold(chain) => {
                let outcome = Outcome::AlwaysMatches {
                    writes,
                    skip_after: effects.skip_after.map(str::to_string),
                    skip: effects.skip,
                    pass: effects.pass,
                };
                let mut paths = vec![skips(Config { tx: after, only_if: config.only_if.clone() })];
                if removable {
                    // Or a `ctl` action removed it.
                    paths.push(goes_on(Config { tx: config.tx, only_if: Some(may_remove) }));
                }
                (outcome, paths)
            }
            _ => {
                let mut tx = config.tx;
                if effects.lua || effects.allow {
                    tx = TxState::unknown();
                } else {
                    tx.forget_writes(chain);
                }
                self.allowed |= effects.allow;
                // What it removes, it removes for the rules after it. (A
                // rule that is decided has no `ctl`, or never matches.)
                self.removals.extend(Removal::of(chain));
                self.interceptable |= effects.disrupts;
                let after = Config { tx, only_if: config.only_if };
                let mut paths = vec![goes_on(after.clone())];
                if effects.skip_after.is_some() || effects.skip > 0 {
                    paths.push(skips(after));
                }
                (Outcome::Kept, paths)
            }
        };

        for path in paths {
            if self.interceptable {
                add_path(&mut self.ended, Path { skip: 0, ..path.clone() });
            }
            match path.has_landed() {
                true => join_into(&mut self.live, path.config),
                false => add_path(&mut self.skipping, path),
            }
        }
        report(outcome)
    }

    /// Evaluates the first rule of `chain` on `tx`, and the rest of the
    /// chain when it matches, as `eval::rule` does on a transaction:
    /// whether the chain matched. `tx` takes the writes of the `setvar`s
    /// that ran, which are added to `writes`.
    fn run(&self, chain: &[RuleLink<'_>], tx: &mut TxState, writes: &mut Vec<Write>) -> Result<bool, Undecidable> {
        let Some((&(rule, link), rest)) = chain.split_first() else {
            return Err(Undecidable);
        };
        // A match also names the record of a collection (`initcol`,
        // `setsid`, `setuid`, `setrsc`), whatever becomes of the chain:
        // that is not a write to `TX`, so the chain is evaluated.
        if link.selections(rule).next().is_some() {
            return Err(Undecidable);
        }
        let mut run_set_vars = |tx: &mut TxState| -> Result<(), Undecidable> {
            for set_var in set_vars((rule, link)) {
                writes.push(fold_set_var(set_var, tx)?);
            }
            Ok(())
        };
        let sec_rule = match rule.kind() {
            RuleKind::SecRuleScript(_) => return Err(Undecidable),
            // A `SecAction` in a chain logs by its own rules.
            RuleKind::SecAction if rule.has_chain_action() || rule.continues_chain() || rule.has_multi_match() => {
                return Err(Undecidable);
            }
            RuleKind::SecAction => {
                run_set_vars(tx)?;
                return Ok(true);
            }
            RuleKind::SecRule(sec_rule) => sec_rule,
        };
        // `multiMatch` inspects more values, and a chain with
        // `sanitizeMatchedBytes` forgets what the one before it matched.
        if rule.has_multi_match() || link.keeps_matched_bytes || link.has_excluded_targets() {
            return Err(Undecidable);
        }
        let operator = constant_operator(sec_rule)?;
        if !link.transformations.iter().all(Transformation::is_known_at_load) {
            return Err(Undecidable);
        }

        let mut matched = false;
        let own = link.targets.iter().map(|&i| &sec_rule.variables[i]);
        for variable in own.chain(link.added_targets.iter().map(|v| &**v)) {
            // A target is read when its turn comes: it sees what the
            // matches of the targets before it wrote.
            let Some(mut value) = known_value(variable, tx)? else {
                continue;
            };
            for transformation in &link.transformations {
                transformation.transform(&mut value, None);
            }
            // `capture` writes what the operator matched to `TX`, also when
            // the operator is negated and so the rule does not match.
            let captures = rule.has_capture();
            let mut cx = Constant { pcre_match_limit: self.pcre_match_limit, captures, failed: false };
            let matches = operator.evaluate_negatable(sec_rule.operator.is_negated(), &mut cx, &value);
            if cx.failed || (matches && captures) {
                return Err(Undecidable);
            }
            if matches {
                run_set_vars(tx)?;
                matched = true;
            }
        }
        if !matched {
            return Ok(false);
        }
        if !rule.has_chain_action() {
            return Ok(true);
        }
        // A chain that no rule continues does not match.
        if rule.next_in_chain().is_none() {
            return Ok(false);
        }
        self.run(rest, tx, writes)
    }
}

/// The steps of all the phases.
fn steps(plan: &Plan) -> impl Iterator<Item = &Step> {
    Phase::ALL.iter().flat_map(|&phase| plan.for_phase(phase))
}

/// The rules that run of all the phases, each with the links of its chain.
fn chains(plan: &Plan) -> impl Iterator<Item = (&Rule, Vec<RuleLink<'_>>)> {
    steps(plan).filter_map(|step| match step {
        Step::Rule { rule, chain } => Some((&**rule, links(rule, chain))),
        _ => None,
    })
}

/// The chains that no rule continues, and the markers that do not exist.
fn lint_chains(plan: &Plan) -> Vec<Lint> {
    let markers: BTreeSet<&str> = steps(plan)
        .filter_map(|step| match step {
            Step::Marker { name } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    let mut lints = Vec::new();
    for (first, chain) in chains(plan) {
        for &(rule, link) in &chain {
            if rule.has_chain_action() && rule.next_in_chain().is_none() {
                lints.push(Lint::OpenChain { rule: RuleRef::of(first) });
            }
            for a in on_chain_match((rule, link)) {
                if let RuleAction::SkipAfter(a) = a
                    && !markers.contains(a.marker())
                {
                    lints.push(Lint::UnknownMarker { marker: a.marker().to_string(), rule: RuleRef::of(first) });
                }
            }
        }
    }
    lints
}

/// The text with macros of a rule of a chain, wherever it has some.
fn strings<'a>((rule, link): RuleLink<'a>) -> Vec<&'a RunTimeString> {
    let mut strings: Vec<&RunTimeString> = Vec::new();
    strings.extend(rule.as_sec_rule().and_then(|sec_rule| sec_rule.operator.param.as_ref()));
    for set_var in set_vars((rule, link)) {
        strings.push(set_var.key());
        match set_var.operation() {
            SetVarOperation::Set(s) | SetVarOperation::Add(s) | SetVarOperation::Subtract(s) => strings.push(s),
            SetVarOperation::SetToOne | SetVarOperation::Unset => {}
        }
    }
    strings.extend(rule.actions().tags().map(|tag| &tag.string));
    strings.extend(on_chain_match((rule, link)).filter_map(|a| match a {
        RuleAction::Msg(a) => Some(&a.string),
        RuleAction::LogData(a) => Some(&a.string),
        RuleAction::SetEnv(a) => Some(&a.string),
        RuleAction::InitCol(a) => Some(&a.string),
        RuleAction::SetIdentifier(a) => Some(&a.string),
        _ => None,
    }));
    strings
}

/// The rules that read a key of `TX`, as a target or in a macro.
struct TxReaders {
    /// The key as the first of them writes it.
    key: String,
    /// The first rules of their chains, in order.
    rules: Vec<RuleRef>,
}

/// The keys of `TX` the rules name with a literal key, all in lower case.
#[derive(Default)]
struct TxUse {
    /// The keys read, in the order they are first read.
    read: Vec<(Vec<u8>, TxReaders)>,
    written: BTreeSet<Vec<u8>>,
    /// The literal prefixes of the keys written with macros.
    written_prefixes: Vec<Vec<u8>>,
    /// A rule may run Lua, which may write any key.
    lua: bool,
}

impl TxUse {
    fn of(plan: &Plan) -> TxUse {
        let mut tx = TxUse::default();
        for (first, chain) in chains(plan) {
            tx.lua |= Effects::of(&chain).lua;
            for &(rule, link) in &chain {
                let own = rule.as_sec_rule().map_or(&[][..], |sec_rule| &sec_rule.variables);
                let targets = own.iter().chain(link.added_targets.iter().map(|v| &**v));
                targets.for_each(|variable| tx.add_read(variable, first));
                for part in strings((rule, link)).into_iter().flat_map(RunTimeString::parts) {
                    if let Part::Macro(variable) = part {
                        tx.add_read(variable, first);
                    }
                }
                for set_var in set_vars((rule, link)).filter(|s| s.destination() == Destination::Tx) {
                    let key = set_var.key().literal_prefix().to_ascii_lowercase();
                    match set_var.key().contains_macro() {
                        true => tx.written_prefixes.push(key),
                        false => drop(tx.written.insert(key)),
                    }
                }
            }
        }
        tx
    }

    /// Adds what `variable` reads, in the chain of the rule `first`.
    fn add_read(&mut self, variable: &Variable, first: &Rule) {
        let Some(TxRead::Value(key) | TxRead::Count(key)) = variable.tx_read() else { return };
        let reader = RuleRef::of(first);
        let lower = key.as_bytes().to_ascii_lowercase();
        match self.read.iter_mut().find(|(read, _)| *read == lower) {
            Some((_, readers)) if readers.rules.last() == Some(&reader) => {}
            Some((_, readers)) => readers.rules.push(reader),
            None => self.read.push((lower, TxReaders { key: key.to_string(), rules: vec![reader] })),
        }
    }

    /// The keys read or written.
    fn keys(&self) -> BTreeSet<Vec<u8>> {
        self.read.iter().map(|(key, _)| key).chain(&self.written).cloned().collect()
    }

    /// The keys read that nothing writes.
    fn unwritten(&self) -> impl Iterator<Item = Lint> {
        // `capture` writes `0` to `9`, a failed regular expression the two
        // flags.
        let by_the_engine = |key: &[u8]| matches!(key, [b'0'..=b'9']) || key.starts_with(b"msc_pcre_");
        let by_a_rule = |key: &Vec<u8>| {
            self.lua || self.written.contains(key) || self.written_prefixes.iter().any(|prefix| key.starts_with(prefix))
        };
        self.read.iter().filter(move |(key, _)| !by_the_engine(key) && !by_a_rule(key)).map(|(_, readers)| {
            let TxReaders { key, rules } = readers;
            Lint::UnwrittenTx { key: key.clone(), rule: rules[0].clone(), readers: rules.len() }
        })
    }
}
