//! The message of a rule that matched: what the engine reports about it.
//!
//! A [`RuleMessage`] is the event itself, as data: the rule, what it says
//! about the match (`msg`, `logdata`, `severity`, `tag`s), and what
//! matched. An embedder reads it from
//! [`Transaction::rule_messages`](crate::Transaction::rule_messages), or
//! receives it from the server log callback
//! ([`ServerLogFormat::RuleMessage`](crate::ServerLogFormat)).
//!
//! The logs are renderings of it: the error log line and the `H` part of
//! the native audit log (`text.rs`), and the `messages` of the JSON audit
//! log (`json.rs`). The request they mention (client, host, URI, unique
//! id) is taken from the transaction.
//!
//! While its rule is evaluated the message is also where the actions
//! write (`RuleAction::run`); it borrows the rule, which outlives every
//! transaction.

mod json;
mod text;

use std::borrow::Cow;
use std::io::Write;

use crate::operators::operator::Operator;
use crate::rule::Rule;
use crate::transaction::Transaction;
use crate::variables::variable_origin::VariableOrigin;
use crate::variables::variable_value::VariableValue;
use modsecurity_codec::chars::limit_to;

/// A match of a rule's operator: what the match message is made of. Most
/// matches are never logged, so the text is only built on demand.
#[derive(Debug, Clone)]
pub struct Matched<'r> {
    pub(crate) operator: &'r Operator,
    /// The operator's parameter as shown in the message, at match time.
    pub(crate) param: Cow<'r, [u8]>,
    /// The variable that matched (before transformations).
    pub(crate) value: VariableValue,
}

/// What the logs write in the place of request data when part H of the
/// audit log is encrypted: the match message, the reference, `logdata`,
/// the values of the macros of `msg`.
const MASK: &[u8] = b"[encrypted]";

/// [`MASK`], or nothing in the place of nothing.
fn mask_unless_empty(present: bool) -> Cow<'static, [u8]> {
    Cow::Borrowed(if present { MASK } else { b"" })
}

/// The request data of a message as a log shows it
/// ([`RuleMessage::shown`]).
struct Shown<'m> {
    /// `msg`, with its macros expanded.
    message: Cow<'m, [u8]>,
    /// The match message. Masked, it is all of it: besides the value it
    /// names the variable (`ARGS:name`: the name is the client's) and the
    /// operator's parameter, which can hold request data (its macros are
    /// expanded at match time) or give the value away (`@streq 1`).
    matched: Cow<'m, [u8]>,
    /// Where the match is. Masked, as its offsets and lengths tell where
    /// the matched values are in the request and how long they are.
    reference: Cow<'m, [u8]>,
    /// `logdata`, cut to [`DATA_SHOWN`] bytes: all of it is made of the
    /// request.
    data: Cow<'m, [u8]>,
}

/// The bytes of `logdata` the logs show (the rest is counted:
/// `(12 characters omitted)`).
const DATA_SHOWN: usize = 200;

/// The bytes of a reference the text logs show.
const REFERENCE_SHOWN: usize = 200;

/// The bytes of a reference a message keeps, and the JSON audit log shows:
/// the limit of the C++ library (its `MAX_REFERENCE_SIZE`), whose tests
/// read that much of it.
pub(crate) const REFERENCE_KEPT: usize = 1024;

/// Where a reference ended ([`RuleMessage::reference_mark`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReferenceMark {
    kept: usize,
    len: usize,
}

/// The number of decimal digits of `n`.
fn decimal_digits(n: usize) -> usize {
    n.checked_ilog10().map_or(1, |d| d as usize + 1)
}

#[derive(Debug, Clone)]
pub struct RuleMessage<'r> {
    pub(crate) rule: &'r Rule,
    pub(crate) data: Vec<u8>,
    pub(crate) is_disruptive: bool,
    /// The last match of the rule's operator, if any (see
    /// [`RuleMessage::match_message`]).
    pub(crate) matched: Option<Matched<'r>>,
    pub(crate) message: Vec<u8>,
    /// Where in `message` the values of its macros are: what comes from
    /// the transaction. The text logs escape the quotes there, and an
    /// encrypted part H masks them.
    pub(crate) message_expanded: Vec<std::ops::Range<usize>>,
    /// Whether the message goes to the server log, when `log` or `nolog`
    /// said so: see [`RuleMessage::server_logged`].
    pub(crate) server_log: Option<bool>,
    /// Whether the message is kept for the audit log (`auditlog`,
    /// `noauditlog`, and `log` and `nolog`, which imply them): see
    /// [`RuleMessage::audit_logged`].
    pub(crate) audit_log: bool,
    /// The first [`REFERENCE_KEPT`] bytes of the reference (see
    /// [`RuleMessage::reference`]): all the logs show. A match can add to
    /// it for every byte of a value (`@validateByteRange`), so the rest is
    /// only counted.
    reference: Vec<u8>,
    /// The length of the whole reference.
    reference_len: usize,
    pub(crate) severity: Option<u8>,
    pub(crate) tags: Vec<Vec<u8>>,
}

impl<'r> RuleMessage<'r> {
    pub(crate) fn new(rule: &'r Rule) -> Self {
        RuleMessage {
            rule,
            data: Vec::new(),
            is_disruptive: false,
            matched: None,
            message: Vec::new(),
            message_expanded: Vec::new(),
            server_log: None,
            audit_log: true,
            reference: Vec::new(),
            reference_len: 0,
            severity: None,
            tags: Vec::new(),
        }
    }

    /// Empties the message for the next match of its rule. Which logs it
    /// goes to (`log`, `nolog`, `auditlog`, `noauditlog`) stays as the
    /// rule's actions set it.
    pub(crate) fn start_next_match(&mut self) {
        self.data.clear();
        self.is_disruptive = false;
        self.matched = None;
        self.message.clear();
        self.message_expanded.clear();
        self.reference.clear();
        self.reference_len = 0;
        self.severity = None;
        self.tags.clear();
    }

    /// The message that stands for the further matches of a `multiMatch`
    /// rule that has `limit` messages: it goes where they went, without
    /// what comes from a match (the data, the value matched, the
    /// reference, and the tags with a macro).
    pub(crate) fn further_matches_not_logged(&self, limit: usize) -> Self {
        let mut summary = self.clone();
        summary.start_next_match();
        summary.is_disruptive = self.is_disruptive;
        summary.severity = self.severity;
        summary.message = format!("Further matches of this rule are not logged ({limit} messages per rule).").into();
        let fixed = self.rule.actions.tags().filter(|tag| !tag.contains_macro());
        summary.tags = fixed.map(|tag| tag.text().into_owned()).collect();
        summary
    }

    /// The match message: `Matched "Operator ..." against variable ...`;
    /// empty when the operator did not match.
    pub fn match_message(&self) -> Vec<u8> {
        self.matched.as_ref().map_or_else(Vec::new, |m| {
            m.operator.resolve_match_message(&m.param, m.value.key_with_collection(), m.value.value())
        })
    }

    /// The request data of the message as a log shows it: with the values
    /// the `sanitize*` actions hide hidden, and the first `reference_shown`
    /// bytes of the reference; or `masked`, when part H of the audit log is
    /// encrypted (`SecAuditLogEncryptedParts`).
    fn shown(&self, t: &Transaction<'_>, masked: bool, reference_shown: usize) -> Shown<'_> {
        if masked {
            return Shown {
                message: Cow::Owned(t.logged_text(&self.masked_message()).into_owned()),
                matched: mask_unless_empty(self.matched.is_some()),
                reference: mask_unless_empty(!self.reference.is_empty()),
                data: mask_unless_empty(!self.data.is_empty()),
            };
        }
        // The values are hidden in the parts of the match message: the
        // message cuts them and escapes what is in them, and a short one
        // would hide letters of the message's own words.
        let matched = self.matched.as_ref().map_or_else(Vec::new, |m| {
            let param = t.logged_text(&m.param);
            let key = t.logged_text(m.value.key_with_collection());
            let value = t.logged_text(m.value.value());
            m.operator.resolve_match_message(&param, &key, &value)
        });
        Shown {
            message: t.logged_text(&self.message),
            matched: Cow::Owned(matched),
            reference: Cow::Owned(self.logged_reference(reference_shown)),
            data: Cow::Owned(limit_to(DATA_SHOWN, &t.logged_text(&self.data))),
        }
    }

    /// `msg` with the values of its macros masked.
    fn masked_message(&self) -> Vec<u8> {
        let mut masked = Vec::with_capacity(self.message.len());
        let mut at = 0;
        for range in &self.message_expanded {
            masked.extend_from_slice(&self.message[at..range.start]);
            masked.extend_from_slice(MASK);
            at = range.end;
        }
        masked.extend_from_slice(&self.message[at..]);
        masked
    }

    // --- the rule ---

    /// The `id` of the rule.
    pub fn rule_id(&self) -> Option<crate::rule::Id> {
        self.rule.id()
    }

    /// The file the rule was read from, and its line there.
    pub fn rule_location(&self) -> (&'r str, usize) {
        (self.rule.file_name(), self.rule.line_number())
    }

    /// The `rev` of the rule.
    pub fn rev(&self) -> &'r str {
        &self.rule.metadata().rev
    }

    /// The `ver` of the rule.
    pub fn ver(&self) -> &'r str {
        &self.rule.metadata().ver
    }

    /// The `maturity` of the rule.
    pub fn maturity(&self) -> u8 {
        self.rule.metadata().maturity
    }

    /// The `accuracy` of the rule.
    pub fn accuracy(&self) -> u8 {
        self.rule.metadata().accuracy
    }

    // --- what the rule says about the match ---

    /// The `msg` of the rule, with its macros expanded.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// The `logdata` of the rule, with its macros expanded.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The `severity` of the rule (0 to 7).
    pub fn severity(&self) -> Option<u8> {
        self.severity
    }

    /// The `tag`s of the rule, with their macros expanded.
    pub fn tags(&self) -> impl Iterator<Item = &[u8]> {
        self.tags.iter().map(Vec::as_slice)
    }

    /// Whether the rule interrupted the transaction (`deny`, `drop`,
    /// `redirect`): the message is then the log of the intervention.
    pub fn is_disruptive(&self) -> bool {
        self.is_disruptive
    }

    // --- where it is logged ---
    //
    // Two switches, both on for a rule that says nothing. `log` turns
    // both on and `nolog` both off; `auditlog` and `noauditlog` set the
    // second one only. The actions apply in the order they run, so
    // `log,noauditlog` is a message for the server log only and
    // `nolog,auditlog` one for the audit log only. A message with both
    // off is not reported at all.
    //
    // While no `log` or `nolog` ran (the rule's, its chain's, or the
    // `SecDefaultAction`'s), the server log follows the audit log's
    // switch: a rule with `noauditlog` alone is not logged anywhere. The
    // regression suite of OWASP CRS 4.8 needs exactly that, as it is run
    // for nginx (`tests/regression/nginx-overrides.yaml`, tests 980170-1
    // and 980170-2: no log line for rule 980170, which has `noauditlog`
    // and no `log`). CRS 4.25 has a `SecDefaultAction` with `log` for that
    // rule, so it is logged.

    /// Whether the message goes to the server (error) log: to the server
    /// log callback, or for a rule that interrupts, in the log of the
    /// intervention.
    pub fn server_logged(&self) -> bool {
        self.server_log.unwrap_or(self.audit_log)
    }

    /// Whether the message is kept for the audit log: it is written in
    /// its part `H`, and with `SecAuditEngine RelevantOnly` it makes the
    /// transaction relevant.
    pub fn audit_logged(&self) -> bool {
        self.audit_log
    }

    // --- what matched ---

    /// The name of the operator that matched (`Rx`, `Pm`, ...); `None`
    /// for a rule without one (`SecAction`).
    pub fn operator(&self) -> Option<&'static str> {
        self.matched.as_ref().map(|m| m.operator.name())
    }

    /// The parameter of the operator, as the match message shows it.
    pub fn operator_parameter(&self) -> Option<&[u8]> {
        self.matched.as_ref().map(|m| &*m.param)
    }

    /// The variable that matched, with its collection
    /// (`ARGS:name`), and its value before the transformations.
    pub fn variable(&self) -> Option<(&[u8], &[u8])> {
        self.matched.as_ref().map(|m| (m.value.key_with_collection(), m.value.value()))
    }

    /// Where the match is in the request, as the logs write it
    /// (`o0,4v64,13t:lowercase`): `v<start>,<size>` is where the variable
    /// is in the request, `o<start>,<size>` where the match is in its
    /// value, and `t:<name>` each transformation applied before matching.
    /// Only its first [`REFERENCE_KEPT`] bytes are kept; see
    /// [`RuleMessage::reference_len`].
    pub fn reference(&self) -> &[u8] {
        &self.reference
    }

    /// The length of the whole reference, of which [`RuleMessage::reference`]
    /// has the start.
    pub fn reference_len(&self) -> usize {
        self.reference_len
    }

    /// Adds `piece` to the reference (kept while there is room).
    pub(crate) fn push_reference(&mut self, piece: &[u8]) {
        let room = REFERENCE_KEPT.saturating_sub(self.reference.len());
        self.reference.extend_from_slice(&piece[..piece.len().min(room)]);
        self.reference_len += piece.len();
    }

    /// Adds where a match is in the value, `o<offset>,<len>`.
    pub(crate) fn push_match_offset(&mut self, offset: usize, len: usize) {
        self.push_position('o', offset, len);
    }

    /// Adds where the matched value comes from in the request,
    /// `v<offset>,<len>`.
    pub(crate) fn push_origin(&mut self, origin: VariableOrigin) {
        self.push_position('v', origin.offset, origin.length);
    }

    /// Adds `<kind><offset>,<len>`: written while there is room, only
    /// counted after (a value can have a match at each of its bytes, and
    /// an origin for each argument of the request).
    fn push_position(&mut self, kind: char, offset: usize, len: usize) {
        if self.reference.len() < REFERENCE_KEPT {
            // Writing to a `Vec` cannot fail.
            let _ = write!(self.reference, "{kind}{offset},{len}");
            self.reference.truncate(REFERENCE_KEPT);
        }
        self.reference_len += 2 + decimal_digits(offset) + decimal_digits(len);
    }

    /// The reference as a log writes it: its first `shown` bytes
    /// ([`REFERENCE_SHOWN`] in the text logs, [`REFERENCE_KEPT`] in the
    /// JSON audit log), and how many more there are (`... (12 characters
    /// omitted)`).
    pub(crate) fn logged_reference(&self, shown: usize) -> Vec<u8> {
        let mut logged = self.reference[..self.reference.len().min(shown)].to_vec();
        if self.reference_len > shown {
            logged.extend_from_slice(format!(" ({} characters omitted)", self.reference_len - shown).as_bytes());
        }
        logged
    }

    /// Where the reference ends now, for [`RuleMessage::rewind_reference`].
    pub(crate) fn reference_mark(&self) -> ReferenceMark {
        ReferenceMark { kept: self.reference.len(), len: self.reference_len }
    }

    /// Takes back what was added to the reference since `mark`: the
    /// offsets of an operator that found something in a value the rule
    /// did not match (`!@validateByteRange`).
    pub(crate) fn rewind_reference(&mut self, mark: ReferenceMark) {
        self.reference.truncate(mark.kept);
        self.reference_len = mark.len;
    }

    /// The number of the rule's phase (`phase:2`).
    pub fn phase_number(&self) -> u8 {
        self.rule.phase().number()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reference keeps its first 200 bytes and counts the rest: the
    /// logs write what they wrote of the whole one (`limit_to(200, ..)`),
    /// on generated sequences of pieces and match offsets.
    #[test]
    fn the_reference_is_cut_as_the_logs_cut_it() {
        use rand::{Rng, SeedableRng};
        let rule = crate::rule::Rule::new(Default::default(), "", 0, crate::rule::RuleKind::SecAction);
        let mut rng = rand::rngs::StdRng::seed_from_u64(9);
        for _ in 0..2000 {
            let mut rm = RuleMessage::new(&rule);
            let mut whole = Vec::new();
            for _ in 0..rng.random_range(0..300) {
                if rng.random_bool(0.5) {
                    let (offset, len) = (rng.random_range(0..2_000_000), rng.random_range(0..20_000));
                    rm.push_match_offset(offset, len);
                    whole.extend_from_slice(format!("o{offset},{len}").as_bytes());
                } else {
                    let piece: Vec<u8> = (0..rng.random_range(0..40)).map(|_| rng.random_range(b'a'..=b'z')).collect();
                    rm.push_reference(&piece);
                    whole.extend_from_slice(&piece);
                }
            }
            assert_eq!(rm.reference_len(), whole.len());
            assert_eq!(rm.reference(), &whole[..whole.len().min(REFERENCE_KEPT)]);
            for shown in [REFERENCE_SHOWN, REFERENCE_KEPT] {
                assert_eq!(rm.logged_reference(shown), modsecurity_codec::chars::limit_to(shown, &whole));
            }
        }
    }
}
