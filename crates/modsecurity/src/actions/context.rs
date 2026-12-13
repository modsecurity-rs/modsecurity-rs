//! [`ActionContext`]: what an action may do when it runs.

use std::sync::Arc;

use crate::actions::disruptive::allow::AllowType;
use crate::audit_log::{AuditLogStatus, Parts, PartsChange};
use crate::collection::Persistent;
use crate::intervention::InterventionLog;
use crate::rule::Rule;
use crate::rule::message::RuleMessage;
use crate::rules_set::properties::{ParseXmlIntoArgs, RuleEngine};
use crate::run_time_string::RunTimeString;
use crate::transaction::{BodyProcessor, Extent, Place, Transaction};

/// What an action may do while it runs: write to the debug log, expand
/// its text, fill in the rule message, decide the intervention, steer
/// rule evaluation, change `ctl:` settings, and set collection keys and
/// identifiers. Actions see the transaction only through this.
///
/// (`setvar` and `exec` are part of the engine: they resolve variables or
/// run Lua, and reach the transaction with [`ActionContext::engine`].)
pub struct ActionContext<'c, 't, 'm> {
    t: &'c mut Transaction<'t>,
    rule: &'c Rule,
    rm: &'c mut RuleMessage<'m>,
}

impl<'c, 't, 'm> ActionContext<'c, 't, 'm> {
    pub fn new(t: &'c mut Transaction<'t>, rule: &'c Rule, rm: &'c mut RuleMessage<'m>) -> Self {
        ActionContext { t, rule, rm }
    }

    /// The transaction and the rule, for the actions that are part of the
    /// engine (`setvar`, `exec`).
    pub fn engine(&mut self) -> (&mut Transaction<'t>, &'c Rule) {
        (self.t, self.rule)
    }

    // --- text ----------------------------------------------------------

    /// `string` with its macros expanded for this transaction, as a string
    /// of the rule (`%{rule.id}` is its id).
    pub fn expand(&self, string: &RunTimeString) -> Vec<u8> {
        string.expand_in_rule(self.t, self.rule).into_owned()
    }

    // --- rule message --------------------------------------------------

    /// Whether the rule's message goes to the server log (`log`, `nolog`).
    pub fn set_server_log(&mut self, server_log: bool) {
        self.rm.server_log = Some(server_log);
    }

    /// Whether the rule's message is kept for the audit log (`auditlog`,
    /// `noauditlog`, and `log` and `nolog`, which imply them).
    pub fn set_audit_log(&mut self, audit_log: bool) {
        self.rm.audit_log = audit_log;
    }

    /// `msg`; `expanded` is where in it the macros' values are (see
    /// [`RunTimeString::expand_marked`]).
    pub fn set_message(&mut self, message: Vec<u8>, expanded: Vec<std::ops::Range<usize>>) {
        self.rm.message = message;
        self.rm.message_expanded = expanded;
    }

    /// `string` expanded for this rule, with where the macros' values are.
    pub fn expand_marked(&self, string: &RunTimeString) -> (Vec<u8>, Vec<std::ops::Range<usize>>) {
        let mut expanded = Vec::new();
        let text = string.expand_marked(self.t, self.rule, &mut expanded);
        (text, expanded)
    }

    /// `logdata`.
    pub fn set_log_data(&mut self, data: Vec<u8>) {
        self.rm.data = data;
    }

    /// `tag`.
    pub fn add_tag(&mut self, tag: Vec<u8>) {
        self.rm.tags.push(tag);
    }

    /// `severity` of the rule message.
    pub fn set_severity(&mut self, severity: u8) {
        self.rm.severity = Some(severity);
    }

    // --- intervention --------------------------------------------------

    /// The status set so far for the intervention (by `status` or a
    /// disruptive action), if any.
    pub fn intervention_status(&self) -> Option<u16> {
        self.t.outcome.intervention.status()
    }

    /// `status`.
    pub fn set_intervention_status(&mut self, status: u16) {
        self.t.outcome.intervention.set_status(status);
    }

    /// Interrupts the transaction as `deny` does: with 403, unless a
    /// `status` action set another status. A `status:200` would let the
    /// request through: it answers 403 too.
    pub fn deny(&mut self) {
        let status = self.intervention_status().filter(|&status| status != 200).unwrap_or(403);
        self.disrupt(status, None);
    }

    /// Interrupts the transaction with `status` (and a redirection to
    /// `url`): the rule message is marked disruptive. Its log line becomes
    /// the intervention's log when the actions of the rule have all run
    /// (`RuleRun::log`): the ones after this one may still set the message,
    /// its data and its severity.
    pub fn disrupt(&mut self, status: u16, url: Option<Vec<u8>>) {
        self.rm.is_disruptive = true;
        self.t.outcome.intervention.disrupt(status, url, InterventionLog::None);
    }

    /// Drops the pending intervention (`pass`): status, URL and log.
    pub fn reset_intervention(&mut self) {
        self.t.outcome.intervention.reset();
    }

    /// `HIGHEST_SEVERITY`: the highest severity (the lowest number) so
    /// far, 255 when there is none.
    pub fn highest_severity(&self) -> u8 {
        self.t.outcome.highest_severity_value()
    }

    /// Records a matched rule's severity in `HIGHEST_SEVERITY` (kept when
    /// it is higher than the one so far).
    pub fn raise_highest_severity(&mut self, severity: u8) {
        let highest = &mut self.t.outcome.highest_severity;
        *highest = Some(highest.map_or(severity, |h| h.min(severity)));
    }

    // --- rule evaluation -----------------------------------------------

    /// `skip`: the number of rules to skip.
    pub fn skip_next(&mut self, rules: usize) {
        self.t.eval.skip_next = rules;
    }

    /// `skipAfter`: skips rules up to the `SecMarker` `name`.
    pub fn skip_after(&mut self, name: &Arc<str>) {
        self.t.eval.marker = Some(Arc::clone(name));
    }

    /// `allow`.
    pub fn allow(&mut self, allow_type: AllowType) {
        self.t.eval.allow_type = Some(allow_type);
    }

    // --- ctl: ------------------------------------------------------------

    pub fn set_rule_engine(&mut self, state: RuleEngine) {
        self.t.ctl.rule_engine = Some(state);
    }

    pub fn set_request_body_access(&mut self, access: bool) {
        self.t.ctl.request_body_access = Some(access);
    }

    pub fn set_parse_xml_into_args(&mut self, value: ParseXmlIntoArgs) {
        self.t.ctl.parse_xml_into_args = Some(value);
    }

    pub fn set_audit_engine(&mut self, status: AuditLogStatus) {
        self.t.ctl.audit_engine = Some(status);
    }

    pub fn change_audit_log_parts(&mut self, change: PartsChange, parts: Parts) {
        self.t.ctl.audit_log_modifier.push((change, parts));
    }

    pub fn remove_rules_by_id(&mut self, ids: &[std::ops::RangeInclusive<crate::rule::Id>]) {
        self.t.ctl.rule_remove_by_id.extend_from_slice(ids);
    }

    pub fn remove_scores_by_id(&mut self, ids: &[std::ops::RangeInclusive<crate::rule::Id>]) {
        self.t.ctl.score_remove_by_id.extend_from_slice(ids);
    }

    pub fn remove_rules_by_tag(&mut self, tag: String) {
        self.t.ctl.rule_remove_by_tag.push(tag);
    }

    pub fn remove_target_by_id(&mut self, id: crate::rule::Id, target: String) {
        self.t.ctl.rule_remove_target_by_id.push((id, target));
    }

    pub fn remove_target_by_tag(&mut self, tag: String, target: String) {
        self.t.ctl.rule_remove_target_by_tag.push((tag, target));
    }

    /// `ctl:requestBodyProcessor`: the processor, and `REQBODY_PROCESSOR`
    /// set to its name. JSON and XML are chosen over what the
    /// `Content-Type` says; `URLENCODED` only replaces what it says, so it
    /// does not undo a JSON or XML chosen before (as in C++).
    pub fn set_request_body_processor(&mut self, processor: BodyProcessor) {
        let body = &mut self.t.body;
        match processor {
            BodyProcessor::Json | BodyProcessor::Xml => body.chosen = Some(processor),
            BodyProcessor::UrlEncoded | BodyProcessor::Multipart => body.from_content_type = Some(processor),
        }
        let offset = self.t.vars.offset;
        self.t.vars.reqbody_processor.set(processor.name().as_bytes(), offset);
    }

    // --- collections and identifiers -----------------------------------

    /// `setrsc`: `RESOURCE` and the key of the resource collection.
    pub fn set_resource(&mut self, key: Vec<u8>) {
        let offset = self.t.vars.offset;
        self.t.vars.resource.set(&key, offset);
        self.t.collections.resource.set_key(key);
    }

    /// `setsid`: `SESSIONID` and the key of the session collection.
    pub fn set_session_id(&mut self, key: Vec<u8>) {
        let offset = self.t.vars.offset;
        self.t.vars.session_id.set(&key, offset);
        self.t.collections.session.set_key(key);
    }

    /// `setuid`: `USERID` and the key of the user collection.
    pub fn set_user_id(&mut self, key: Vec<u8>) {
        let offset = self.t.vars.offset;
        self.t.vars.user_id.set(&key, offset);
        self.t.collections.user.set_key(key);
    }

    /// `initcol`: the key of a persistent collection.
    pub fn init_collection(&mut self, collection: Persistent, key: Vec<u8>) {
        self.t.collections.persistent_mut(collection).set_key(key);
    }

    /// The key of a persistent collection.
    pub fn collection_key(&self, collection: Persistent) -> &[u8] {
        self.t.collections.persistent(collection).key()
    }

    /// `expirevar`: `name` of `collection` expires in `seconds`.
    pub fn expire(&mut self, collection: Persistent, name: &[u8], seconds: u64) {
        let set =
            self.t.collections.persistent(collection).set_expiry(name, self.t.rules.properties.web_app_id(), seconds);
        self.t.stored(set);
    }

    /// `setenv`: `name` in the transaction's `ENV`.
    pub fn set_env(&mut self, name: Vec<u8>, value: Vec<u8>) {
        self.t.variable_envs.insert(name, value);
    }
    // --- audit log -----------------------------------------------------

    /// `sanitize*`: the audit log hides `extent` of the values named
    /// `name` at `place`.
    pub(crate) fn hide_in_audit_log(&mut self, place: Place, name: &[u8], extent: Extent) {
        self.t.outcome.sanitize.hide(place, name, extent);
    }

    /// `sanitize*`: the messages of the rules hide `value` as well.
    pub(crate) fn hide_in_messages(&mut self, value: &[u8]) {
        self.t.outcome.sanitize.hide_in_messages(value);
    }

    /// The variables the rule (with the rules of its chain) matched, as
    /// `MATCHED_VARS` has them: the variable (`ARGS:a`) and its value
    /// after the transformations.
    pub fn matched_variables(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.t.vars.matches.iter().map(|(name, value, _)| (name.to_vec(), value.to_vec())).collect()
    }

    /// What the operators of the chain matched in the variable `key`
    /// (`ARGS:a`), when its rules keep it (`sanitizeMatchedBytes`).
    pub fn matched_bytes(&self, key: &[u8]) -> Vec<Vec<u8>> {
        let matched = self.t.eval.matched_bytes.iter();
        matched.filter(|(k, _)| k == key).map(|(_, bytes)| bytes.clone()).collect()
    }
}

impl crate::DebugSink for ActionContext<'_, '_, '_> {
    fn debug_enabled(&self, level: u8) -> bool {
        self.t.debug_enabled(level)
    }

    fn debug(&self, level: u8, message: &str) {
        self.t.debug(level, message);
    }
}
