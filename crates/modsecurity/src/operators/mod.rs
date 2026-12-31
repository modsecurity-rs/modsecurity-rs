//! The operators of the rules. An [`Operator`] is a matcher of the
//! `modsecurity-operators` crate, or one of the two that are part of the
//! engine itself because they need the transaction: `@inspectFile` (it runs
//! a Lua script or a program with it) and `@verifyChallenge` (it checks a
//! challenge token against its client). [`RuleOperator`] is one with what
//! its rule says of it, and [`MatchContext`] what a matcher sees of the
//! transaction.

pub mod inspect_file;

use std::borrow::Cow;

use modsecurity_native::regex::{Limits, MatchError};
use modsecurity_operators::{
    Compare, Comparison, Context, DetectSQLi, DetectXSS, FuzzyHash, GeoLookup, IpMatch, NoMatch, Number,
    Operator as Matcher, Param, Pm, Rx, Text, TextMatch, UnconditionalMatch, ValidateByteRange, ValidateDTD,
    ValidateSchema, ValidateUrlEncoding, ValidateUtf8Encoding, VerifyNumber, geo_lookup, usual_match_message,
};
use modsecurity_seclang::OperatorName;

use crate::macro_string::MacroString;
use crate::operators::inspect_file::InspectFile;
use crate::rule::Rule;
use crate::rule_message::RuleMessage;
use crate::rule_set::files::Files;
use crate::transaction::Transaction;

/// What a matcher may do while it evaluates a value: read its parameter
/// for this transaction, record what it matched, and write to the debug
/// log. Matchers see the transaction only through this, as a [`Context`].
pub struct MatchContext<'c, 't, 'm> {
    t: &'c mut Transaction<'t>,
    rule: &'c Rule,
    rm: &'c mut RuleMessage<'m>,
    /// The operator's parameter with its macros, when it has one.
    param: Option<&'c MacroString>,
}

impl<'c, 't, 'm> MatchContext<'c, 't, 'm> {
    /// The context of an operator of `rule` whose parameter is `param`.
    pub fn new(
        t: &'c mut Transaction<'t>,
        rule: &'c Rule,
        rm: &'c mut RuleMessage<'m>,
        param: Option<&'c MacroString>,
    ) -> Self {
        MatchContext { t, rule, rm, param }
    }
}

/// A SecRule operator (`@rx`, `@pm`, ...): one of the matchers of the
/// `modsecurity-operators` crate, which see the `MatchContext` through
/// that crate's `Context`, or `@inspectFile`, which needs the transaction
/// itself.
#[derive(Debug)]
pub enum Operator {
    Matcher(Box<dyn Matcher>),
    InspectFile(InspectFile),
    /// `@verifyChallenge`: a challenge token solved by the client of the
    /// transaction (see [`crate::challenge`]).
    VerifyChallenge,
}

impl Operator {
    /// The operator name shown in match messages and the debug log (e.g.
    /// `Rx`).
    pub fn name(&self) -> &'static str {
        match self {
            Operator::Matcher(op) => op.name(),
            Operator::InspectFile(_) => "InspectFile",
            Operator::VerifyChallenge => "VerifyChallenge",
        }
    }

    /// The parameter, for operators that take one.
    pub fn param(&self) -> Option<&Param> {
        match self {
            Operator::Matcher(op) => op.param(),
            Operator::InspectFile(op) => Some(op.param()),
            Operator::VerifyChallenge => None,
        }
    }

    /// Whether `input` matches (before the negation of `!@op`).
    pub fn evaluate(&self, cx: &mut MatchContext<'_, '_, '_>, input: &[u8]) -> bool {
        match self {
            Operator::Matcher(op) => op.evaluate(cx, input),
            Operator::InspectFile(op) => op.evaluate(cx.t, input),
            Operator::VerifyChallenge => verify_challenge(cx.t, input),
        }
    }

    /// The result of the rule's operator: [`Operator::evaluate`] with the
    /// negation of `!@op` applied (some matchers do not match on a failure
    /// even when negated).
    pub fn evaluate_negatable(&self, negated: bool, cx: &mut MatchContext<'_, '_, '_>, input: &[u8]) -> bool {
        match self {
            Operator::Matcher(op) => op.evaluate_negatable(negated, cx, input),
            _ => self.evaluate(cx, input) != negated,
        }
    }

    /// Whether the operator is known not to match a value of ASCII
    /// letters and digits only.
    pub fn never_matches_plain(&self) -> bool {
        match self {
            Operator::Matcher(op) => op.never_matches_plain(),
            Operator::InspectFile(_) | Operator::VerifyChallenge => false,
        }
    }

    /// The text logged for a match of `value` in the variable `key`;
    /// `param` is `RuleOperator::message_param` at the time of the match.
    pub fn match_message(&self, param: &[u8], key: &[u8], value: &[u8]) -> Vec<u8> {
        match self {
            Operator::Matcher(op) => op.match_message(param, key, value),
            // The parameter of an operator of the engine is the rule's own
            // text.
            _ => usual_match_message(self.name(), param, false, key, value),
        }
    }
}

/// `@verifyChallenge`: whether `token` is one the client of the transaction
/// solved.
///
/// Not inlined, as `InspectFile::evaluate` is not: the rule loop, where
/// `Operator::evaluate` is, then compiles as it does for the matchers alone
/// (with these inlined, every request of the CRS ran about 0.6% more
/// instructions).
#[inline(never)]
fn verify_challenge(t: &mut Transaction<'_>, token: &[u8]) -> bool {
    match crate::challenge::verify_for(t, token) {
        Ok(_) => true,
        Err(rejected) => {
            crate::debug_log!(t, 4, "VerifyChallenge: {}", rejected.reason());
            false
        }
    }
}

/// The operator of a rule: the operator, its parameter with its macros,
/// and whether the rule negates it (`!@op`).
#[derive(Debug)]
pub struct RuleOperator {
    pub op: Operator,
    /// The parameter as written, for operators that take one.
    pub param: Option<MacroString>,
    negated: bool,
}

impl RuleOperator {
    /// The operator `op` of a rule, whose parameter is written `param`;
    /// `negated` for `!@op`.
    pub fn new(op: Operator, param: MacroString, negated: bool) -> Self {
        let param = op.param().is_some().then_some(param);
        RuleOperator { op, param, negated }
    }

    /// Whether no plain value (ASCII letters and digits only) matches.
    pub(crate) fn never_matches_plain(&self) -> bool {
        !self.negated && self.op.never_matches_plain()
    }

    pub fn evaluate(&self, t: &mut Transaction<'_>, rule: &Rule, input: &[u8], rm: &mut RuleMessage<'_>) -> bool {
        let mark = rm.reference_mark();
        let mut cx = MatchContext::new(t, rule, rm, self.param.as_ref());
        let matched = self.op.evaluate_negatable(self.negated, &mut cx, input);
        if !matched {
            // What the operator found in a value the rule does not match
            // is not part of where the rule matched.
            rm.rewind_reference(mark);
        }
        matched
    }

    /// The parameter as the match message shows it: expanded for `t` (as a
    /// string of `rule`) or the literal, depending on the operator.
    pub fn message_param(&self, t: &Transaction<'_>, rule: &Rule) -> Cow<'_, [u8]> {
        match (self.op.param(), &self.param) {
            (Some(param), Some(string)) if param.is_expanded_in_message() => string.expand_in_rule(t, rule),
            (Some(param), _) => Cow::Borrowed(&param.literal),
            (None, _) => Cow::Borrowed(b""),
        }
    }
}

/// Builds the operator named `op` (case insensitive, without the `@`)
/// with a literal parameter, for the tests; `file` is the configuration
/// file of the rule. `None` when there is no such operator,
/// `Some(Err(message))` when it cannot be built. It has `noMatch` too,
/// which is not of SecLang but of the unit suite.
pub fn instantiate(op: &str, param_str: &str, file: &str) -> Option<Result<Operator, String>> {
    if op.eq_ignore_ascii_case("noMatch") {
        return Some(Ok(NoMatch.into()));
    }
    let op = OperatorName::from_name(op)?;
    Some(build(op, &MacroString::from_text(param_str), file, &Files::default()))
}

impl<M: Matcher + 'static> From<M> for Operator {
    fn from(matcher: M) -> Self {
        Operator::Matcher(Box::new(matcher))
    }
}

/// Builds the operator `op` of a rule of the configuration file `file`
/// with the parameter `param`, compiling or loading (from `files`) what
/// the parameter names.
pub(crate) fn build(op: OperatorName, param: &MacroString, file: &str, files: &Files) -> Result<Operator, String> {
    let param = Param::new(param.text().into_owned(), param.contains_macro());
    Ok(match op {
        OperatorName::BeginsWith => Text::new(TextMatch::BeginsWith, param).into(),
        OperatorName::Contains => Text::new(TextMatch::Contains, param).into(),
        OperatorName::ContainsWord => Text::new(TextMatch::ContainsWord, param).into(),
        OperatorName::DetectSqli => DetectSQLi::new().into(),
        OperatorName::DetectXss => DetectXSS::new().into(),
        OperatorName::EndsWith => Text::new(TextMatch::EndsWith, param).into(),
        OperatorName::Eq => Compare::new(Comparison::Eq, param).into(),
        OperatorName::FuzzyHash => FuzzyHash::new(param, file, files)?.into(),
        OperatorName::Ge => Compare::new(Comparison::Ge, param).into(),
        OperatorName::GeoLookup => match geo_lookup::UNAVAILABLE {
            None => GeoLookup.into(),
            Some(error) => return Err(error.to_string()),
        },
        OperatorName::Gt => Compare::new(Comparison::Gt, param).into(),
        OperatorName::InspectFile => Operator::InspectFile(InspectFile::new(param, file)?),
        OperatorName::IpMatch => IpMatch::new(param)?.into(),
        OperatorName::IpMatchFromFile => IpMatch::from_file(param, file, files)?.into(),
        OperatorName::Le => Compare::new(Comparison::Le, param).into(),
        OperatorName::Lt => Compare::new(Comparison::Lt, param).into(),
        OperatorName::Pm => Pm::new(param).into(),
        OperatorName::PmFromFile => Pm::from_files(param, file, files)?.into(),
        #[cfg(unix)]
        OperatorName::Rbl => modsecurity_operators::Rbl::new(param).into(),
        #[cfg(not(unix))]
        OperatorName::Rbl => return Err("@rbl needs DNS lookups, which this system does not have.".to_string()),
        OperatorName::Rx => Rx::new(param, false)?.into(),
        OperatorName::RxGlobal => Rx::new(param, true)?.into(),
        OperatorName::StrEq => Text::new(TextMatch::StrEq, param).into(),
        OperatorName::StrMatch => Text::new(TextMatch::StrMatch, param).into(),
        OperatorName::UnconditionalMatch => UnconditionalMatch.into(),
        OperatorName::ValidateByteRange => ValidateByteRange::new(param)?.into(),
        OperatorName::ValidateDtd => ValidateDTD::new(param, file, files)?.into(),
        OperatorName::ValidateSchema => ValidateSchema::new(param, file, files)?.into(),
        OperatorName::ValidateUrlEncoding => ValidateUrlEncoding.into(),
        OperatorName::ValidateUtf8Encoding => ValidateUtf8Encoding.into(),
        OperatorName::VerifyCc => VerifyNumber::new(Number::Cc, param)?.into(),
        OperatorName::VerifyChallenge => Operator::VerifyChallenge,
        OperatorName::VerifyCpf => VerifyNumber::new(Number::Cpf, param)?.into(),
        OperatorName::VerifySsn => VerifyNumber::new(Number::Ssn, param)?.into(),
        OperatorName::VerifySvnr => VerifyNumber::new(Number::Svnr, param)?.into(),
        OperatorName::Within => Text::new(TextMatch::Within, param).into(),
    })
}

impl crate::DebugSink for MatchContext<'_, '_, '_> {
    fn debug_enabled(&self, level: u8) -> bool {
        self.t.debug_enabled(level)
    }

    fn debug(&self, level: u8, message: &str) {
        self.t.debug(level, message);
    }
}

impl MatchContext<'_, '_, '_> {
    /// Sets `MSC_PCRE_ERROR` and `TX.MSC_PCRE_ERROR`.
    fn set_pcre_error(&mut self) {
        let t = &mut *self.t;
        let off = t.vars.offset;
        t.vars.msc_pcre_error.set_flag(true, off);
        t.tx.set(b"MSC_PCRE_ERROR", b"1");
        crate::debug_log!(t, 7, "Set TX.MSC_PCRE_ERROR to 1");
    }
}

impl Context for MatchContext<'_, '_, '_> {
    /// `param` with its macros expanded for this transaction, borrowed
    /// when it has none.
    fn expand<'p>(&self, param: &'p Param) -> Cow<'p, [u8]> {
        match self.param {
            Some(string) if param.has_macros() => Cow::Owned(string.expand_in_rule(self.t, self.rule).into_owned()),
            _ => Cow::Borrowed(&param.literal),
        }
    }

    /// Whether the rule has the `capture` action.
    fn wants_captures(&self) -> bool {
        self.rule.capture
    }

    /// Stores a captured value as `TX:<group>` (`TX:0` ... `TX:9`); for
    /// rules that capture ([`Self::wants_captures`]).
    fn set_capture(&mut self, group: usize, value: &[u8]) {
        self.t.tx.set(group.to_string().as_bytes(), value);
    }

    /// Records the position of a match in the input (`o<start>,<length>`
    /// in the reference of the rule message).
    fn record_match(&mut self, start: usize, len: usize) {
        self.rm.push_match_offset(start, len);
        if let Some(ranges) = &mut self.t.eval.match_ranges {
            ranges.push(start..start.saturating_add(len));
        }
    }

    fn geo_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>> {
        self.t.rules.properties.settings.geo_db.clone()
    }

    fn asn_db(&self) -> Option<std::sync::Arc<geo_lookup::GeoDb>> {
        self.t.rules.properties.settings.asn_db.clone()
    }

    fn set_geo(&mut self, name: &[u8], value: &[u8]) {
        self.t.vars.geo.add(name, value, 0);
    }

    /// `SecPcreMatchLimit` (`None` when not set, or 0: PCRE2's own), and
    /// what is left of `SecPcreTimeLimit`.
    fn search_limits(&self) -> Limits<'_> {
        Limits {
            match_limit: self.t.rules.properties.settings.pcre_match_limit.and_then(std::num::NonZeroU32::new),
            time: self.t.eval.regex_time.as_ref(),
        }
    }

    /// Reports a regular expression that failed to compile: logs it and
    /// sets `MSC_PCRE_ERROR` and `TX.MSC_PCRE_ERROR`.
    fn report_invalid_regex(&mut self, pattern: &str) {
        crate::debug_log!(self.t, 1, "Error with regular expression: \"{}\"", pattern);
        self.set_pcre_error();
    }

    /// Reports a failed regular expression search by `op_name`: sets
    /// `MSC_PCRE_ERROR` (and `MSC_PCRE_LIMITS_EXCEEDED` when a limit was
    /// hit), in TX too, and logs the error. When the time is used up the
    /// phase ends the request ([`Transaction::out_of_regex_time`]).
    fn report_failed_search(&mut self, pattern: &str, error: MatchError, op_name: &str) {
        let what = match error {
            MatchError::MatchLimit => "MATCH_LIMIT",
            MatchError::TimeLimit => "TIME_LIMIT",
            MatchError::Other => "OTHER",
        };
        self.set_pcre_error();
        let t = &mut *self.t;
        let off = t.vars.offset;
        t.eval.out_of_regex_time |= error == MatchError::TimeLimit;
        if error != MatchError::Other {
            t.vars.msc_pcre_limits_exceeded.set_flag(true, off);
            t.tx.set(b"MSC_PCRE_LIMITS_EXCEEDED", b"1");
            crate::debug_log!(t, 7, "Set TX.MSC_PCRE_LIMITS_EXCEEDED to 1");
        }
        crate::debug_log!(t, 1, "{}: regex error '{}' for pattern '{}'", op_name, what, pattern);
    }

    /// `SecHttpBlKey` (empty when not set), for `@rbl`.
    fn httpbl_key(&self) -> &[u8] {
        self.t.rules.properties.settings.httpbl_key.as_deref().unwrap_or_default().as_bytes()
    }

    /// The document the XML request body processor parsed and whether it
    /// is well formed, for `@validateDTD` and
    /// `@validateSchema`; `None` without a document.
    fn xml_document(&self) -> Option<(&modsecurity_native::libxml2::Document, bool)> {
        self.t.body.xml.as_ref().and_then(|x| Some((x.document()?, x.well_formed())))
    }
}

/// Evaluating operators in tests, with a fresh transaction and an empty rule.
#[cfg(test)]
pub(crate) mod test_support {
    use super::Operator;
    use crate::instance::ModSecurity;
    use crate::rule::{Rule, RuleKind};
    use crate::rule_message::RuleMessage;
    use crate::rule_set::RulesBuilder;
    use crate::transaction::Transaction;

    /// `op` applied to `input` in a new transaction.
    pub fn eval(op: &Operator, input: &[u8]) -> bool {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        eval_in(op, &mut t, input)
    }

    /// `op` applied to `input` in `t`, for a rule without actions.
    pub fn eval_in(op: &Operator, t: &mut Transaction<'_>, input: &[u8]) -> bool {
        let rule = Rule::new(Default::default(), "", 0, RuleKind::SecAction);
        let mut rm = RuleMessage::new(&rule);
        op.evaluate(&mut super::MatchContext::new(t, &rule, &mut rm, None), input)
    }
}
