//! A transaction: one HTTP request and its response, fed by the connector
//! phase by phase and inspected by the rules.
//!
//! A `Transaction` borrows its `ModSecurity` instance and `Rules` for its
//! whole life (`'a`): whoever creates the transaction keeps both alive
//! for as long as it exists. The rule messages it accumulates borrow the
//! rules for the same lifetime.
//!
//! Its state is grouped by what it is for:
//!
//! - `http` ([`HttpData`]): the request and response as the connector
//!   reported them (addresses, URI, bodies, status);
//! - `vars` ([`TransactionVariables`]), `tx` (the variables rules set),
//!   `records` (its records in the
//!   persistent ones) and `env`: the variables rules inspect
//!   (`ARGS` is `t.vars.args`);
//! - `body` ([`BodyProcessing`]): the request body processors' state;
//! - `ctl` ([`CtlOverrides`]): the settings rules changed with `ctl:`;
//! - `eval` ([`EvalState`], see `crate::eval`): where rule evaluation is (skips, the
//!   `SecMarker` being skipped to, `allow`, chains, captures);
//! - `outcome` ([`Outcome`]): the intervention and the messages for the
//!   logs.
//!
//! The steps a connector drives are in `request.rs` (connection, URI,
//! headers, body) and `response.rs` (status, headers, body), the argument
//! parsing in `arguments.rs`, the request body processors in `body.rs` and
//! the `ctl:` changes in `ctl.rs`. This file has the state, creating a
//! transaction, running a phase, the body buffers both directions share,
//! the logging phase and the intervention.

mod arguments;
mod body;
mod ctl;
mod request;
mod response;
pub(crate) mod sanitize;

pub(crate) use ctl::CtlOverrides;
pub(crate) use sanitize::{Extent, HiddenValues, Place};
use std::any::Any;
use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::collection::Record;
use crate::eval::EvalState;
use crate::instance::ModSecurity;
use crate::intervention::{Intervention, InterventionLog, PendingIntervention};
use crate::records::Records;
use crate::rule::Rule;
use crate::rule_message::RuleMessage;
use crate::rule_set::Rules;
use crate::rule_set::properties::{BodyLimitAction, RuleEngine};
use crate::variables::VariableName;
pub use crate::variables::table::TransactionVariables;
use modsecurity_body::multipart::TmpFile;
use modsecurity_body::xml::Xml;
use modsecurity_seclang::values::Phase;
use modsecurity_variables::NamedVariables;
use sha2::{Digest, Sha256};

pub(crate) use modsecurity_seclang::values::BodyProcessor;

/// Which body a piece is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyDirection {
    Request,
    Response,
}

/// `SecRequestBodyLimit` when it is not set: 128 MB, as ModSecurity v2
/// and libmodsecurity from 3.0.18.
const REQUEST_BODY_DEFAULT_LIMIT: u64 = 134_217_728;

/// `SecResponseBodyLimit` when it is not set: 512 KB, as ModSecurity v2
/// and libmodsecurity from 3.0.18.
const RESPONSE_BODY_DEFAULT_LIMIT: u64 = 524_288;

/// The HTTP exchange as the connector reported it, and what is derived
/// from it directly (decoded URIs, the bodies, the status code).
#[derive(Default)]
pub(crate) struct HttpData {
    pub(crate) client_ip_address: String,
    pub(crate) client_port: u16,
    pub(crate) server_ip_address: String,
    pub(crate) server_port: u16,
    pub(crate) request_host_name: String,
    /// The HTTP version: 1.1, 2.0, ...
    pub(crate) http_version: String,
    /// The raw URI that was requested.
    pub(crate) uri: Vec<u8>,
    /// Where the first argument of the query string over
    /// `SecArgumentsLimit` starts in the request, if one is.
    pub(crate) query_refused_at: Option<usize>,
    pub(crate) request_body: Vec<u8>,
    pub(crate) response_body: Vec<u8>,
    /// Combined size of all arguments (`ARGS_COMBINED_SIZE`).
    pub(crate) args_combined_size: usize,
    /// The status of the response: 200 until the response headers (or
    /// `update_status_code`) give it.
    pub(crate) response_status: u16,
}

/// Whether the rules were given the request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Given {
    /// The request body phase has not run (and never does, for a request
    /// that ends before it: a body past its limit, for one).
    #[default]
    NotYet,
    /// The phase ran with the body, parsed when it has a processor.
    Yes,
    /// The phase ran without it (`SecRequestBodyAccess Off`).
    No,
}

/// Request body processing: the body's type, the processor chosen for it
/// and the processors' state.
#[derive(Default)]
pub(crate) struct BodyProcessing {
    /// The processor of the `Content-Type` (`None`: a type without one).
    /// `ctl:requestBodyProcessor=URLENCODED` replaces it.
    pub(crate) from_content_type: Option<BodyProcessor>,
    /// The JSON or XML processor a rule chose with
    /// `ctl:requestBodyProcessor`, which comes first.
    pub(crate) chosen: Option<BodyProcessor>,
    pub(crate) xml: Option<Xml>,
    pub(crate) upload_files: Vec<TmpFile>,
    /// How the request body was parsed (`None`: it was not).
    pub(crate) parsed: Option<sanitize::ParsedBody>,
    /// Whether the rules of the request body phase were given the body.
    pub(crate) given_to_rules: Given,
    /// Whether the request body went past its limit.
    pub(crate) request_over_limit: bool,
    /// Whether the response body went past its limit.
    pub(crate) response_over_limit: bool,
}

/// What the rules decided and reported: the intervention, the messages
/// for the logs, the highest severity.
#[derive(Default)]
pub(crate) struct Outcome<'a> {
    /// Messages saved by `log`/`msg`/... for the audit log.
    pub(crate) rule_messages: Vec<RuleMessage<'a>>,
    /// The pending disruptive action, handed out by
    /// [`Transaction::intervention`].
    pub(crate) intervention: PendingIntervention,
    /// Sticky flag set the first time a disruptive intervention is consumed
    /// through [`Transaction::intervention`].
    pub(crate) is_interrupted: bool,
    /// `HIGHEST_SEVERITY`: the highest severity (the lowest number) of the
    /// rules that matched so far, set by the `severity` action; 255, above
    /// every severity (0 to 7), until one did.
    pub(crate) highest_severity: u8,
    /// What the `sanitize*` actions hide in the audit log.
    pub(crate) hidden: HiddenValues,
    /// The ids of the rules whose scores were not set
    /// (`SecRemoveScoreById`, `...ByTag`, `ctl:removeScoreById`): the
    /// `score_removals` of the JSON audit log.
    pub(crate) removed_scores: std::collections::BTreeSet<crate::rule::Id>,
}

pub struct Transaction<'a> {
    pub(crate) ms: &'a ModSecurity,
    pub(crate) rules: &'a Rules,
    /// The unique ID of the transaction (`UNIQUE_ID`).
    pub(crate) id: String,
    /// Creation time, in seconds since the epoch.
    pub(crate) time_stamp: i64,
    /// When it was created, on the monotonic clock: `DURATION` counts
    /// from here.
    pub(crate) created: std::time::Instant,
    pub(crate) http: HttpData,
    pub(crate) vars: TransactionVariables,
    /// The variables rules set (`TX`).
    pub(crate) tx: NamedVariables,
    /// Its records in the persistent collections.
    pub(crate) records: Records<'a>,
    /// Environment variables set by `setenv`.
    pub(crate) env: BTreeMap<Vec<u8>, Vec<u8>>,
    pub(crate) body: BodyProcessing,
    pub(crate) ctl: CtlOverrides,
    pub(crate) eval: EvalState<'a>,
    pub(crate) outcome: Outcome<'a>,
    /// What the `challenge` action found out about the client.
    pub(crate) challenge: crate::challenge::ChallengeState,
    pub(crate) log_callback_data: Option<Box<dyn Any + Send>>,
}

/// The id of a transaction: the one given, or one made of the time in
/// seconds and random digits (`UNIQUE_ID` is digits and one `.`, as the
/// C++ library's). Eighteen digits after the point: the name of an entry
/// of the concurrent audit log is made of the id, and two transactions of
/// one second with one id would write to one file.
fn transaction_id(id: Option<&str>, timestamp: i64) -> String {
    match id {
        Some(id) => id.to_string(),
        None => {
            let mut rng = rand::rng();
            let before = rand::Rng::random_range(&mut rng, 0..100u32);
            let after = rand::Rng::random_range(&mut rng, 0..1_000_000_000_000_000_000u64);
            format!("{timestamp}{before}.{after:018}")
        }
    }
}

impl<'a> Transaction<'a> {
    /// A transaction with a generated unique id. `log_callback_data` is handed
    /// to the server log callback.
    pub fn new(ms: &'a ModSecurity, rules: &'a Rules, log_callback_data: Option<Box<dyn Any + Send>>) -> Self {
        Self::with_optional_id(ms, rules, None, log_callback_data)
    }

    /// The id of the transaction as a part of a file name (an entry of the
    /// audit log, an uploaded file). An id can come from the client
    /// (nginx: `modsecurity_transaction_id "$http_x_request_id"`): one of
    /// letters, digits, `.`, `_` and `-` that is not long is the name; of
    /// any other, the bytes that are not those become `_`, and the start
    /// of its SHA-256 follows, which tells it from the other ids that
    /// give the same name.
    pub(crate) fn id_in_file_name(&self) -> Cow<'_, str> {
        /// The longest id in a file name: a name has 255 bytes, and the
        /// time comes before the id.
        const LONGEST: usize = 96;
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-');
        let id = &self.id;
        if !id.is_empty() && id.len() <= LONGEST && id.bytes().all(plain) {
            return Cow::Borrowed(id);
        }
        let mut name: String =
            id.bytes().take(LONGEST).map(|byte| if plain(byte) { char::from(byte) } else { '_' }).collect();
        name.push('-');
        for byte in &Sha256::digest(id.as_bytes())[..8] {
            name += &format!("{byte:02x}");
        }
        Cow::Owned(name)
    }

    /// A transaction with the unique id `id`.
    pub fn with_id(
        ms: &'a ModSecurity,
        rules: &'a Rules,
        id: &str,
        log_callback_data: Option<Box<dyn Any + Send>>,
    ) -> Self {
        Self::with_optional_id(ms, rules, Some(id), log_callback_data)
    }

    fn with_optional_id(
        ms: &'a ModSecurity,
        rules: &'a Rules,
        id: Option<&str>,
        log_callback_data: Option<Box<dyn Any + Send>>,
    ) -> Self {
        let timestamp = crate::utils::system::now();
        if let Some(dir) = &rules.properties.settings.data_directory {
            crate::collection::set_data_dir_once(dir);
        }
        let mut t = Transaction {
            ms,
            rules,
            id: transaction_id(id, timestamp),
            time_stamp: timestamp,
            created: std::time::Instant::now(),
            http: HttpData { response_status: 200, ..Default::default() },
            vars: TransactionVariables::new(),
            tx: NamedVariables::new(VariableName::Tx.name()),
            records: Records::new(|collection| {
                let properties = &rules.properties;
                Record::new(ms.collection(collection), properties.web_app_id(), properties.collection_timeout())
            }),
            env: BTreeMap::new(),
            body: BodyProcessing::default(),
            ctl: CtlOverrides::default(),
            eval: EvalState::new(rules.properties.settings.pcre_time_limit.unwrap_or(0)),
            challenge: Default::default(),
            outcome: Outcome { highest_severity: u8::MAX, ..Default::default() },
            log_callback_data,
        };
        t.vars.url_encoded_error.set_flag(false, 0);
        t.vars.msc_pcre_error.set_flag(false, 0);
        t.vars.msc_pcre_limits_exceeded.set_flag(false, 0);
        crate::debug_log!(&t, 4, "Initializing transaction");
        t
    }

    /// Runs the rules of `phase`.
    fn evaluate_phase(&mut self, phase: Phase) {
        crate::eval::phase::run(phase, self);
    }

    /// The time of `SecPcreTimeLimit` is used up, and a search of a
    /// regular expression in `rule` failed: from here on the rules that
    /// have one do not see what they look for. With the rule engine `On`
    /// the transaction is interrupted with a 403, or a request could use
    /// up the time to hide what comes after. Otherwise, and in the logging
    /// phase, where there is nothing to interrupt any more, the server log
    /// says so.
    pub(crate) fn out_of_regex_time(&mut self, phase: Phase, rule: &Rule) {
        let limit = self.rules.properties.settings.pcre_time_limit.unwrap_or(0);
        let what = format!(
            "The regular expressions of the rules took longer than SecPcreTimeLimit ({limit} ms) in one transaction, \
             the last one in rule {}",
            rule.reference()
        );
        let first = !std::mem::replace(&mut self.eval.regex_time_reported, true);
        let interrupts = self.rule_engine() == RuleEngine::Enabled && phase != Phase::Logging;
        if interrupts && !self.outcome.is_interrupted {
            crate::debug_log!(self, 1, "{}: access denied", what);
            let log = format!("ModSecurity: Access denied with code 403. {what}");
            self.outcome.intervention.disrupt(403, None, InterventionLog::Text(log));
        } else if first {
            crate::debug_log!(self, 1, "{}: later searches fail", what);
            self.ms.report_out_of_regex_time(self.log_callback_data.as_deref(), &what);
        }
    }

    /// The body of the request or of the response as kept so far.
    fn body_mut(&mut self, direction: BodyDirection) -> &mut Vec<u8> {
        match direction {
            BodyDirection::Request => &mut self.http.request_body,
            BodyDirection::Response => &mut self.http.response_body,
        }
    }

    /// `SecRequestBodyLimit` or `SecResponseBodyLimit` in bytes, 0 for no
    /// limit. A limit that is not set is the default of ModSecurity v2
    /// ([`REQUEST_BODY_DEFAULT_LIMIT`], [`RESPONSE_BODY_DEFAULT_LIMIT`]):
    /// a configuration that says nothing does not keep a body of any size
    /// in memory.
    pub(crate) fn body_limit(&self, direction: BodyDirection) -> u64 {
        let settings = &self.rules.properties.settings;
        match direction {
            BodyDirection::Request => settings.request_body_limit.unwrap_or(REQUEST_BODY_DEFAULT_LIMIT),
            BodyDirection::Response => settings.response_body_limit.unwrap_or(RESPONSE_BODY_DEFAULT_LIMIT),
        }
    }

    /// Records that a body is over its limit, for the rules
    /// (`INBOUND_DATA_ERROR`, `OUTBOUND_DATA_ERROR`) and for the server.
    fn set_body_over_limit(&mut self, direction: BodyDirection) {
        let off = self.vars.offset;
        match direction {
            BodyDirection::Request => {
                self.vars.inbound_data_error.set_flag(true, off);
                self.body.request_over_limit = true;
            }
            BodyDirection::Response => {
                self.vars.outbound_data_error.set_flag(true, off);
                self.body.response_over_limit = true;
            }
        }
    }

    /// Adds `buf` to a body. Past the body's limit ([`Self::body_limit`]),
    /// `INBOUND_DATA_ERROR` (`OUTBOUND_DATA_ERROR`) is 1 and the limit
    /// action decides:
    ///
    /// - `ProcessPartial`: the body is kept up to the limit; returns
    ///   `false`.
    /// - `Reject`, and no action set (the default of ModSecurity v2): with
    ///   the rule engine `On`, the transaction is interrupted with a 403.
    ///   Otherwise the body is kept up to the limit, so that rules that
    ///   only detect see what `On` would reject.
    fn append_body(&mut self, direction: BodyDirection, buf: &[u8]) -> bool {
        let settings = &self.rules.properties.settings;
        let (action, kind) = match direction {
            BodyDirection::Request => (settings.request_body_limit_action, "Request"),
            BodyDirection::Response => (settings.response_body_limit_action, "Response"),
        };
        let limit = usize::try_from(self.body_limit(direction)).unwrap_or(usize::MAX);
        let current_size = self.body_mut(direction).len();
        if limit == 0 || current_size + buf.len() <= limit {
            self.body_mut(direction).extend_from_slice(buf);
            return true;
        }

        self.set_body_over_limit(direction);
        crate::debug_log!(self, 5, "{} body is bigger than the maximum expected.", kind);
        let keep_up_to_limit = |t: &mut Self| {
            let n = limit.saturating_sub(current_size).min(buf.len());
            t.body_mut(direction).extend_from_slice(&buf[..n]);
        };
        match action.unwrap_or(BodyLimitAction::Reject) {
            BodyLimitAction::ProcessPartial => {
                keep_up_to_limit(self);
                crate::debug_log!(self, 5, "{} body limit is marked to process partial", kind);
                false
            }
            BodyLimitAction::Reject => {
                crate::debug_log!(self, 5, "{} body limit is marked to reject the request", kind);
                if self.rule_engine() == RuleEngine::Enabled {
                    let log = match direction {
                        BodyDirection::Request => "Request body limit is marked to reject the request",
                        BodyDirection::Response => "Response body limit is marked to reject the request",
                    };
                    self.outcome.intervention.disrupt(403, None, InterventionLog::Text(log.to_string()));
                } else {
                    crate::debug_log!(self, 5, "Not rejecting the request as the engine is not Enabled");
                    keep_up_to_limit(self);
                }
                true
            }
        }
    }

    /// The messages of the rules that matched so far, in order.
    pub fn rule_messages(&self) -> &[RuleMessage<'a>] {
        &self.outcome.rule_messages
    }

    /// Phase 5: runs the logging rules, then writes the audit log entry
    /// if the transaction is relevant.
    pub fn process_logging(&mut self) {
        crate::debug_log!(self, 4, "Starting phase LOGGING. (SecRules 5)");

        if !self.phase_runs() {
            return;
        }

        self.evaluate_phase(Phase::Logging);

        let audit = &self.rules.properties.audit_log;
        let mut parts = audit.parts();
        crate::debug_log!(self, 8, "Checking if this request is suitable to be saved as an audit log.");

        if !self.ctl.audit_log_part_changes.is_empty() {
            crate::debug_log!(self, 4, "There was an audit log modifier for this transaction.");
            crate::debug_log!(self, 7, "AuditLog parts before modification(s): {}.", parts.bits());
            for (op, p) in &self.ctl.audit_log_part_changes {
                parts = op.apply(parts, *p);
            }
        }
        crate::debug_log!(self, 8, "Checking if this request is relevant to be part of the audit logs.");
        let saved = audit.save_if_relevant(self, parts);
        if saved {
            crate::debug_log!(self, 8, "Request was relevant to be saved. Parts: {}", parts.bits());
        }
    }

    /// The pending disruptive intervention, if any, with the status code
    /// written into its log. Handing it out clears it: a later intervention
    /// has only what its own actions set.
    pub fn intervention(&mut self) -> Option<Intervention> {
        let it = self.outcome.intervention.take()?;
        self.outcome.is_interrupted = true;
        Some(it)
    }

    /// What a persistent collection answered. When its storage failed,
    /// that is written to the debug log and the server log (see
    /// [`ModSecurity::report_storage_failure`]), and the answer is the
    /// empty one: nothing found, nothing stored.
    pub(crate) fn stored<T: Default>(&self, answer: Result<T, crate::collection::StorageError>) -> T {
        answer.unwrap_or_else(|error| {
            crate::debug_log!(self, 1, "Persistent collection: {}", error);
            self.ms.report_storage_failure(self.log_callback_data.as_deref(), &error);
            T::default()
        })
    }

    /// The rule engine state: this transaction's `ctl:ruleEngine`, else
    /// `SecRuleEngine`; `None` when neither set it (the audit log says so).
    pub(crate) fn rule_engine_state(&self) -> Option<RuleEngine> {
        self.ctl.rule_engine.or(self.rules.properties.settings.rule_engine)
    }

    /// What the rule engine does. When nothing set it, the rules run and
    /// their disruptive actions do not: `DetectionOnly`.
    pub(crate) fn rule_engine(&self) -> RuleEngine {
        self.rule_engine_state().unwrap_or(RuleEngine::DetectionOnly)
    }

    /// Whether rules are evaluated: the rule engine is not `Off`.
    pub(crate) fn rules_run(&self) -> bool {
        self.rule_engine() != RuleEngine::Disabled
    }

    /// [`Self::rules_run`] for a phase that starts, which the debug log
    /// tells when its rules do not.
    fn phase_runs(&self) -> bool {
        let runs = self.rules_run();
        if !runs {
            crate::debug_log!(self, 4, "Rule engine disabled, returning...");
        }
        runs
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        // Deleting the file of an upload writes to the debug log, so the
        // files are deleted here, while the transaction (and its debug
        // log) is still alive.
        for mut file in std::mem::take(&mut self.body.upload_files) {
            file.delete(Some(&*self));
        }
    }
}

/// The debug log of the rule set, with the transaction id and URI on each
/// line.
impl crate::DebugSink for Transaction<'_> {
    fn debug_enabled(&self, level: u8) -> bool {
        self.rules.properties.debug_log.enabled(level)
    }

    fn debug(&self, level: u8, message: &str) {
        self.rules.properties.debug_log.write(level, &self.id, &String::from_utf8_lossy(&self.http.uri), message);
    }
}

#[cfg(test)]
mod tests {

    /// The ids generated in one second are all different. (With a hundred
    /// million possible ids a second, two of a hundred thousand
    /// transactions had the same one more often than not.)
    #[test]
    fn generated_ids_do_not_collide() {
        let ids: std::collections::HashSet<String> =
            (0..100_000).map(|_| super::transaction_id(None, 1_700_000_000)).collect();
        assert_eq!(ids.len(), 100_000);
        let id = ids.iter().next().unwrap();
        assert!(id.starts_with("1700000000") && id.bytes().all(|b| b.is_ascii_digit() || b == b'.'), "{id}");
        assert_eq!(super::transaction_id(Some("given"), 0), "given");
    }
}
