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
//! - `vars` ([`TransactionVariables`], of the `modsecurity-variables` crate), `collections` and
//!   `variable_envs`: the variables rules inspect (`ARGS` is
//!   `t.vars.args`);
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
mod sanitize;

pub(crate) use ctl::CtlOverrides;
pub(crate) use sanitize::{Extent, Place, Sanitize};
use std::any::Any;
use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::collection::collections::Collections;
use crate::eval::EvalState;
use crate::instance::ModSecurity;
use crate::intervention::{Intervention, InterventionLog, PendingIntervention};
use crate::phases::Phase;
use crate::rule::message::RuleMessage;
use crate::rules_set::Rules;
use crate::rules_set::properties::{BodyLimitAction, RuleEngine};
use modsecurity_body::multipart::TmpFile;
use modsecurity_body::xml::Xml;
pub use modsecurity_variables::TransactionVariables;
use sha2::{Digest, Sha256};

/// What parses a request body: the `Content-Type` header says it
/// (multipart or URL-encoded), or a rule does with
/// `ctl:requestBodyProcessor` (JSON, XML or URL-encoded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyProcessor {
    /// `application/x-www-form-urlencoded`.
    UrlEncoded,
    /// `multipart/form-data`.
    Multipart,
    Json,
    Xml,
}

impl BodyProcessor {
    /// The processor of the bodies with this `Content-Type`, whatever its
    /// parameters. JSON and XML have none here: a rule chooses theirs.
    fn from_content_type(value: &[u8]) -> Option<Self> {
        let is = |ty: &[u8]| value.get(..ty.len()).is_some_and(|start| start.eq_ignore_ascii_case(ty));
        if is(b"multipart/form-data") {
            Some(BodyProcessor::Multipart)
        } else if is(b"application/x-www-form-urlencoded") {
            Some(BodyProcessor::UrlEncoded)
        } else {
            None
        }
    }

    /// The name in `REQBODY_PROCESSOR`.
    pub fn name(self) -> &'static str {
        match self {
            BodyProcessor::UrlEncoded => "URLENCODED",
            BodyProcessor::Multipart => "MULTIPART",
            BodyProcessor::Json => "JSON",
            BodyProcessor::Xml => "XML",
        }
    }
}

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
    /// The decoded path of the URI, as `REQUEST_FILENAME` has it.
    pub(crate) uri_no_query_string_decoded: Vec<u8>,
    pub(crate) request_body: Vec<u8>,
    pub(crate) response_body: Vec<u8>,
    /// Combined size of all arguments (`ARGS_COMBINED_SIZE`).
    pub(crate) args_combined_size: usize,
    /// The status of the response: 200 until the response headers (or
    /// `update_status_code`) give it.
    pub(crate) http_code_returned: u16,
}

/// Whether the rules were given the request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Given {
    /// The request body phase has not run (and never does, for a request
    /// that ends before it: a body past its limit, for one).
    NotYet,
    /// The phase ran with the body, parsed when it has a processor.
    Yes,
    /// The phase ran without it (`SecRequestBodyAccess Off`).
    No,
}

/// Request body processing: the body's type, the processor chosen for it
/// and the processors' state.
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
pub(crate) struct Outcome<'a> {
    /// Messages saved by `log`/`msg`/... for the audit log.
    pub(crate) rule_messages: Vec<RuleMessage<'a>>,
    /// The pending disruptive action, handed out by
    /// [`Transaction::intervention`].
    pub(crate) intervention: PendingIntervention,
    /// Sticky flag set the first time a disruptive intervention is consumed
    /// through [`Transaction::intervention`].
    pub(crate) is_interrupted: bool,
    /// The highest severity (the lowest number) of the rules that matched
    /// so far, set by the `severity` action; see [`Outcome::highest_severity_value`].
    pub(crate) highest_severity: Option<u8>,
    /// What the `sanitize*` actions hide in the audit log.
    pub(crate) sanitize: Sanitize,
    /// The ids of the rules whose scores were not set
    /// (`SecRemoveScoreById`, `...ByTag`, `ctl:removeScoreById`): the
    /// `score_removals` of the JSON audit log.
    pub(crate) removed_scores: std::collections::BTreeSet<crate::rule::Id>,
}

impl Outcome<'_> {
    /// `HIGHEST_SEVERITY`: 255, above every severity (0 to 7), until a
    /// rule with a severity matched.
    pub(crate) fn highest_severity_value(&self) -> u8 {
        self.highest_severity.unwrap_or(u8::MAX)
    }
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
    pub(crate) collections: Collections<'a>,
    /// Environment variables set by `setenv`.
    pub(crate) variable_envs: BTreeMap<Vec<u8>, Vec<u8>>,
    pub(crate) body: BodyProcessing,
    pub(crate) ctl: CtlOverrides,
    pub(crate) eval: EvalState<'a>,
    pub(crate) outcome: Outcome<'a>,
    /// What the `challenge` action found out about the client.
    pub(crate) challenge: crate::challenge::ChallengeState,
    pub(crate) log_cb_data: Option<Box<dyn Any + Send>>,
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
    /// A transaction with a generated unique id. `log_cb_data` is handed
    /// to the server log callback.
    pub fn new(ms: &'a ModSecurity, rules: &'a Rules, log_cb_data: Option<Box<dyn Any + Send>>) -> Self {
        Self::with_optional_id(ms, rules, None, log_cb_data)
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
    pub fn with_id(ms: &'a ModSecurity, rules: &'a Rules, id: &str, log_cb_data: Option<Box<dyn Any + Send>>) -> Self {
        Self::with_optional_id(ms, rules, Some(id), log_cb_data)
    }

    fn with_optional_id(
        ms: &'a ModSecurity,
        rules: &'a Rules,
        id: Option<&str>,
        log_cb_data: Option<Box<dyn Any + Send>>,
    ) -> Self {
        let timestamp = crate::utils::system::now();
        if let Some(dir) = &rules.properties.settings.data_directory {
            crate::collection::use_data_dir(dir);
        }
        let mut t = Transaction {
            ms,
            rules,
            id: transaction_id(id, timestamp),
            time_stamp: timestamp,
            created: std::time::Instant::now(),
            http: HttpData {
                client_ip_address: String::new(),
                client_port: 0,
                server_ip_address: String::new(),
                server_port: 0,
                request_host_name: String::new(),
                http_version: String::new(),
                uri: Vec::new(),
                uri_no_query_string_decoded: Vec::new(),
                request_body: Vec::new(),
                response_body: Vec::new(),
                args_combined_size: 0,
                http_code_returned: 200,
            },
            vars: TransactionVariables::new(),
            collections: Collections::new(
                |collection| ms.collection(collection),
                rules.properties.web_app_id(),
                rules.properties.collection_timeout(),
            ),
            variable_envs: BTreeMap::new(),
            body: BodyProcessing {
                from_content_type: None,
                chosen: None,
                xml: None,
                upload_files: Vec::new(),
                parsed: None,
                given_to_rules: Given::NotYet,
                request_over_limit: false,
                response_over_limit: false,
            },
            ctl: CtlOverrides::new(rules),
            eval: EvalState::default(),
            challenge: Default::default(),
            outcome: Outcome {
                rule_messages: Vec::new(),
                intervention: PendingIntervention::default(),
                is_interrupted: false,
                highest_severity: None,
                sanitize: Sanitize::default(),
                removed_scores: std::collections::BTreeSet::new(),
            },
            log_cb_data,
        };
        t.vars.url_encoded_error.set_flag(false, 0);
        t.vars.msc_pcre_error.set_flag(false, 0);
        t.vars.msc_pcre_limits_exceeded.set_flag(false, 0);
        crate::ms_dbg!(&t, 4, "Initializing transaction");
        t
    }

    /// Runs the rules of `phase`.
    fn evaluate_phase(&mut self, phase: Phase) {
        crate::eval::run_phase(self.rules, phase, self);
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
        crate::ms_dbg!(self, 5, "{} body is bigger than the maximum expected.", kind);
        let keep_up_to_limit = |t: &mut Self| {
            let n = limit.saturating_sub(current_size).min(buf.len());
            t.body_mut(direction).extend_from_slice(&buf[..n]);
        };
        match action.unwrap_or(BodyLimitAction::Reject) {
            BodyLimitAction::ProcessPartial => {
                keep_up_to_limit(self);
                crate::ms_dbg!(self, 5, "{} body limit is marked to process partial", kind);
                false
            }
            BodyLimitAction::Reject => {
                crate::ms_dbg!(self, 5, "{} body limit is marked to reject the request", kind);
                if self.rule_engine() == RuleEngine::Enabled {
                    let log = match direction {
                        BodyDirection::Request => "Request body limit is marked to reject the request",
                        BodyDirection::Response => "Response body limit is marked to reject the request",
                    };
                    self.outcome.intervention.disrupt(403, None, InterventionLog::Text(log));
                } else {
                    crate::ms_dbg!(self, 5, "Not rejecting the request as the engine is not Enabled");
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
        crate::ms_dbg!(self, 4, "Starting phase LOGGING. (SecRules 5)");

        if !self.phase_runs() {
            return;
        }

        self.evaluate_phase(Phase::Logging);

        let audit = &self.rules.properties.audit_log;
        let mut parts = audit.parts();
        crate::ms_dbg!(self, 8, "Checking if this request is suitable to be saved as an audit log.");

        if !self.ctl.audit_log_modifier.is_empty() {
            crate::ms_dbg!(self, 4, "There was an audit log modifier for this transaction.");
            crate::ms_dbg!(self, 7, "AuditLog parts before modification(s): {}.", parts.bits());
            for (op, p) in &self.ctl.audit_log_modifier {
                parts = op.apply(parts, *p);
            }
        }
        crate::ms_dbg!(self, 8, "Checking if this request is relevant to be part of the audit logs.");
        let saved = audit.save_if_relevant(self, parts);
        if saved {
            crate::ms_dbg!(self, 8, "Request was relevant to be saved. Parts: {}", parts.bits());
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

    /// Tells the server log that this transaction is not in the audit log
    /// (see [`ModSecurity::report_audit_log_failure`]).
    pub(crate) fn report_audit_log_failure(&self, error: &str) {
        self.ms.report_audit_log_failure(self.log_cb_data.as_deref(), error);
    }

    /// What a persistent collection answered. When its storage failed,
    /// that is written to the debug log and the server log (see
    /// [`ModSecurity::report_storage_failure`]), and the answer is the
    /// empty one: nothing found, nothing stored.
    pub(crate) fn stored<T: Default>(&self, answer: Result<T, crate::collection::StorageError>) -> T {
        answer.unwrap_or_else(|error| {
            crate::ms_dbg!(self, 1, "Persistent collection: {}", error);
            self.ms.report_storage_failure(self.log_cb_data.as_deref(), &error);
            T::default()
        })
    }

    /// Sends a rule message to the server log callback.
    pub(crate) fn server_log(&self, rm: &RuleMessage<'_>) {
        self.ms.server_log(self.log_cb_data.as_deref(), rm, self);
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
            crate::ms_dbg!(self, 4, "Rule engine disabled, returning...");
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
        self.rules.debug(level, &self.id, &String::from_utf8_lossy(&self.http.uri), message);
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
