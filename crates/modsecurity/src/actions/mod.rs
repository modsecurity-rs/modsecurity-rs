//! The SecLang actions that run when a rule matches: [`RuleAction`], the
//! closed set of them with the value each has, and what each does
//! ([`RuleAction::run`]). The parser gives an action with its value read
//! (`modsecurity_seclang::ActionKind`), which `parser/build.rs` makes one of
//! these.
//!
//! What an action says about its rule (`id`, `phase` and the like) is a
//! field of the [`Rule`], and a transformation (`t:`) rewrites a value
//! before the operator runs ([`transformation`]): neither is here. The
//! order the actions of a rule run in is `crate::eval`'s.

pub mod expire_var;
pub mod sanitize;
pub mod set_var;
pub mod transformation;

use std::sync::Arc;

use crate::challenge::{self, Challenged, Level};
use crate::collection::Persistent;
use crate::intervention::InterventionLog;
use crate::lua::Lua;
use crate::phases::Phase;
use crate::rule::Rule;
use crate::rule::message::RuleMessage;
use crate::rules_set::properties::{parse_xml_into_args, rule_engine_state_string};
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;
use crate::utils::string::ssplit_pair;
use crate::utils::system::find_resource;
use modsecurity_seclang::{Ctl, values};
use sanitize::Sanitize;
use set_var::SetVar;

/// A SecLang action of a rule, a `SecDefaultAction` or a
/// `SecRuleUpdateActionById`.
#[derive(Debug)]
pub enum RuleAction {
    /// `allow`, `allow:phase`, `allow:request`: the rules it covers are
    /// skipped.
    Allow(values::Allow),
    /// `block`: stands for the disruptive action of `SecDefaultAction`.
    Block,
    /// `capture`: the operator keeps what it captured in `TX:0` to `TX:9`.
    /// The rule records that it has one.
    Capture,
    /// `challenge`, `challenge:level`: lets a client that passed a challenge
    /// through and answers another one with the challenge page.
    Challenge(Option<Level>),
    /// `ctl:name=value`: changes a setting for the rest of the transaction.
    Ctl(Ctl),
    /// `deny`: answers with the status of `status` (403 without one).
    Deny,
    /// `drop`: as `deny`.
    Drop,
    /// `exec:script.lua`: runs a Lua script.
    Exec(Lua),
    /// `expirevar:collection.variable=seconds`.
    ExpireVar(RunTimeString),
    /// `initcol:collection=key`: the record of a persistent collection.
    InitCol(Persistent, RunTimeString),
    /// `logdata:'...'`: the data of the rule's message.
    LogData(RunTimeString),
    /// `log`, `nolog`, `auditlog`, `noauditlog`.
    Logging(Logging),
    /// `msg:'...'`: the rule's message.
    Msg(RunTimeString),
    /// `multiMatch`: the operator is given the value before and after each
    /// transformation that changes it. The rule records that it has one.
    MultiMatch,
    /// `pass`: the rule matches and the transaction goes on.
    Pass,
    /// `redirect:url`: answers with a redirection (302, or the 3xx status
    /// of `status`).
    Redirect(RunTimeString),
    /// The `sanitize*` actions: what the audit log hides.
    Sanitize(Sanitize),
    /// `setenv:name=value`: a variable of the transaction's `ENV`.
    SetEnv(RunTimeString),
    /// `setsid`, `setuid`, `setrsc`: the record of `SESSION`, `USER` or
    /// `RESOURCE`, with the variable that names it.
    SetIdentifier(Identifier, RunTimeString),
    /// `setvar`.
    SetVar(SetVar),
    /// `severity:N`.
    Severity(u8),
    /// `skip:N`: the next N rules (or chains) are skipped.
    Skip(usize),
    /// `skipAfter:marker`: the rules up to that `SecMarker` are skipped.
    SkipAfter(Arc<str>),
    /// `status:N`: the status the disruptive action answers with.
    Status(u16),
    /// `tag:'...'`.
    Tag(RunTimeString),
    /// `xmlns:prefix=uri`: a namespace for the XPath expressions of the
    /// rule's `XML` targets, which read it from the rule.
    XmlNs { prefix: String, uri: String },
}

/// Which log a rule's message goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Logging {
    /// `log`: the server log and the audit log.
    Log,
    /// `nolog`: neither.
    NoLog,
    /// `auditlog`.
    AuditLog,
    /// `noauditlog`.
    NoAuditLog,
}

/// What `setsid`, `setuid` and `setrsc` name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identifier {
    Session,
    User,
    Resource,
}

impl RuleAction {
    /// `exec:script`: the script at `path` (looked for as a resource of the
    /// configuration), compiled.
    pub(crate) fn exec(path: &str) -> Result<Self, String> {
        let lookup = find_resource(path, "");
        let Some(script) = lookup.path else {
            return Err(format!("exec: Script not found: {}", lookup.looked_at));
        };
        Lua::from_script(&script).map(RuleAction::Exec).map_err(|e| format!("exec: {e}"))
    }

    /// The name of the action, as the reference manual spells it (`deny`,
    /// `skipAfter`): what the debug log prints.
    pub fn name(&self) -> &'static str {
        match self {
            RuleAction::Allow(_) => "allow",
            RuleAction::Block => "block",
            RuleAction::Capture => "capture",
            RuleAction::Challenge(_) => "challenge",
            RuleAction::Ctl(_) => "ctl",
            RuleAction::Deny => "deny",
            RuleAction::Drop => "drop",
            RuleAction::Exec(_) => "exec",
            RuleAction::ExpireVar(_) => "expirevar",
            RuleAction::InitCol(..) => "initcol",
            RuleAction::LogData(_) => "logdata",
            RuleAction::Logging(Logging::Log) => "log",
            RuleAction::Logging(Logging::NoLog) => "nolog",
            RuleAction::Logging(Logging::AuditLog) => "auditlog",
            RuleAction::Logging(Logging::NoAuditLog) => "noauditlog",
            RuleAction::Msg(_) => "msg",
            RuleAction::MultiMatch => "multiMatch",
            RuleAction::Pass => "pass",
            RuleAction::Redirect(_) => "redirect",
            RuleAction::Sanitize(sanitize) => sanitize.name(),
            RuleAction::SetEnv(_) => "setenv",
            RuleAction::SetIdentifier(Identifier::Session, _) => "setsid",
            RuleAction::SetIdentifier(Identifier::User, _) => "setuid",
            RuleAction::SetIdentifier(Identifier::Resource, _) => "setrsc",
            RuleAction::SetVar(_) => "setvar",
            RuleAction::Severity(_) => "severity",
            RuleAction::Skip(_) => "skip",
            RuleAction::SkipAfter(_) => "skipAfter",
            RuleAction::Status(_) => "status",
            RuleAction::Tag(_) => "tag",
            RuleAction::XmlNs { .. } => "xmlns",
        }
    }

    /// Whether the action decides what becomes of the transaction. A rule
    /// has one such action.
    pub fn is_disruptive(&self) -> bool {
        matches!(
            self,
            RuleAction::Allow(_)
                | RuleAction::Challenge(_)
                | RuleAction::Deny
                | RuleAction::Drop
                | RuleAction::Pass
                | RuleAction::Redirect(_)
        )
    }

    /// Whether the action is a disruptive one, or `block`, which stands for
    /// the one of `SecDefaultAction`.
    pub fn is_disruptive_or_block(&self) -> bool {
        self.is_disruptive() || matches!(self, RuleAction::Block)
    }

    /// Runs the action of `rule`, which matched in `t`: what it does to the
    /// transaction and to the message `rm` of the rule.
    pub(crate) fn run(&self, t: &mut Transaction<'_>, rule: &Rule, rm: &mut RuleMessage<'_>) {
        match self {
            // What the rule and the rule set read from them.
            RuleAction::Block | RuleAction::Capture | RuleAction::MultiMatch | RuleAction::XmlNs { .. } => {}

            RuleAction::Allow(allow) => {
                crate::ms_dbg!(
                    t,
                    4,
                    "Dropping the evaluation of upcoming rules in favor of an `allow' action of type: {:?}",
                    allow
                );
                t.eval.allow_type = Some(*allow);
            }
            RuleAction::Challenge(level) => {
                crate::ms_dbg!(t, 8, "Running action challenge");
                run_challenge(*level, t, rule, rm);
            }
            RuleAction::Deny => {
                crate::ms_dbg!(t, 8, "Running action deny");
                deny(t, rm);
            }
            RuleAction::Drop => {
                crate::ms_dbg!(t, 8, "Running action drop [executing deny instead of drop.]");
                deny(t, rm);
            }
            RuleAction::Pass => {
                // The status, the URL and the log set so far go too.
                t.outcome.intervention.reset();
                crate::ms_dbg!(t, 8, "Running action pass");
            }
            RuleAction::Redirect(url) => {
                let url = url.expand_in_rule(t, rule).into_owned();
                // A redirection status set before (by `status`) is kept.
                let status = t.outcome.intervention.status().filter(|status| (301..=307).contains(status));
                disrupt(t, rm, status.unwrap_or(302), Some(url));
            }
            RuleAction::Status(status) => t.outcome.intervention.set_status(*status),

            RuleAction::Logging(logging) => {
                let audit_log = matches!(logging, Logging::Log | Logging::AuditLog);
                if audit_log {
                    crate::ms_dbg!(t, 9, "Saving transaction to logs");
                }
                // `log` and `nolog` imply `auditlog` and `noauditlog`.
                match logging {
                    Logging::Log => rm.server_log = Some(true),
                    Logging::NoLog => rm.server_log = Some(false),
                    Logging::AuditLog | Logging::NoAuditLog => {}
                }
                rm.audit_log = audit_log;
            }
            RuleAction::LogData(data) => rm.data = data.expand_in_rule(t, rule).into_owned(),
            RuleAction::Msg(msg) => {
                // Where in the message the values of its macros are.
                let mut expanded = Vec::new();
                let msg = msg.expand_marked(t, rule, &mut expanded);
                crate::ms_dbg!(t, 9, "Saving msg: {}", String::from_utf8_lossy(&msg));
                rm.message = msg;
                rm.message_expanded = expanded;
            }
            RuleAction::Severity(severity) => {
                // `HIGHEST_SEVERITY`: the lowest number so far.
                let highest = &mut t.outcome.highest_severity;
                let so_far = highest.unwrap_or(u8::MAX);
                *highest = Some(so_far.min(*severity));
                crate::ms_dbg!(t, 9, "This rule severity is: {} current transaction is: {}", severity, so_far);
                rm.severity = Some(*severity);
            }
            RuleAction::Tag(tag) => {
                let tag = tag.expand_in_rule(t, rule).into_owned();
                crate::ms_dbg!(t, 9, "Rule tag: {}", String::from_utf8_lossy(&tag));
                rm.tags.push(tag);
            }

            RuleAction::Skip(rules) => {
                crate::ms_dbg!(t, 5, "Skipping the next {} rules.", rules);
                t.eval.skip_next = *rules;
            }
            RuleAction::SkipAfter(marker) => {
                crate::ms_dbg!(t, 5, "Setting skipAfter for: {}", marker);
                t.eval.marker = Some(Arc::clone(marker));
            }
            RuleAction::Ctl(change) => {
                match change {
                    Ctl::RuleEngine(state) => crate::ms_dbg!(
                        t,
                        8,
                        "Setting SecRuleEngine to {} as requested by a ctl:ruleEngine action",
                        rule_engine_state_string(Some(*state))
                    ),
                    Ctl::AuditEngine(status) => crate::ms_dbg!(
                        t,
                        8,
                        "Setting SecAuditEngine to {} as requested by a ctl:auditEngine action",
                        *status as i32
                    ),
                    Ctl::ParseXmlIntoArgs(value) => crate::ms_dbg!(
                        t,
                        8,
                        "Setting SecParseXmlIntoArgs to {} as requested by a ctl:parseXmlIntoArgs action",
                        parse_xml_into_args(*value).name()
                    ),
                    _ => {}
                }
                t.change(change);
            }
            RuleAction::Exec(script) => {
                crate::ms_dbg!(t, 8, "Running script... {}", script.name());
                script.run(t, None);
            }

            RuleAction::InitCol(collection, key) => {
                let key = key.expand_in_rule(t, rule).into_owned();
                t.collections.persistent_mut(*collection).set_key(key);
                crate::ms_dbg!(
                    t,
                    5,
                    "Collection `{}' initialized with value: {}",
                    collection.name().to_ascii_lowercase(),
                    String::from_utf8_lossy(t.collections.persistent(*collection).key())
                );
            }
            RuleAction::SetIdentifier(identifier, key) => {
                let key = key.expand_in_rule(t, rule).into_owned();
                let vars = &mut t.vars;
                let (what, variable, collection) = match identifier {
                    Identifier::Session => ("Session ID", &mut vars.session_id, Persistent::Session),
                    Identifier::User => ("User collection", &mut vars.user_id, Persistent::User),
                    Identifier::Resource => ("RESOURCE", &mut vars.resource, Persistent::Resource),
                };
                variable.set(&key, vars.offset);
                crate::ms_dbg!(t, 8, "{} initiated with value: '{}'.", what, String::from_utf8_lossy(&key));
                t.collections.persistent_mut(collection).set_key(key);
            }
            RuleAction::SetVar(set_var) => set_var.run(t, rule),
            RuleAction::ExpireVar(expression) => expire_var::run(&expression.expand_in_rule(t, rule), t),
            RuleAction::SetEnv(assignment) => {
                let (name, value) = ssplit_pair(&assignment.expand_in_rule(t, rule), b'=');
                crate::ms_dbg!(
                    t,
                    8,
                    "Setting environment variable: {} to {}",
                    String::from_utf8_lossy(&name),
                    String::from_utf8_lossy(&value)
                );
                // The transaction's own environment: what the `ENV` variable
                // shows and what a program run by `@inspectFile` gets. The
                // environment of the process is not touched.
                t.variable_envs.insert(name, value);
            }
            RuleAction::Sanitize(sanitize) => sanitize.run(t),
        }
    }
}

/// Interrupts the transaction with `status` (and a redirection to `url`):
/// the rule's message is marked disruptive. Its log line becomes the
/// intervention's log when the actions of the rule have all run
/// (`RuleRun::log`): the ones after this one may still set the message, its
/// data and its severity.
fn disrupt(t: &mut Transaction<'_>, rm: &mut RuleMessage<'_>, status: u16, url: Option<Vec<u8>>) {
    rm.is_disruptive = true;
    t.outcome.intervention.disrupt(status, url, InterventionLog::None);
}

/// Interrupts the transaction as `deny` does: with 403, unless a `status`
/// action set another status. A `status:200` would let the request through:
/// it answers 403 too.
fn deny(t: &mut Transaction<'_>, rm: &mut RuleMessage<'_>) {
    let status = t.outcome.intervention.status().filter(|&status| status != 200).unwrap_or(403);
    disrupt(t, rm, status, None);
}

/// The message of a rule whose `challenge` lets the client through is not
/// logged: the client proved itself.
fn not_logged(rm: &mut RuleMessage<'_>) {
    rm.server_log = Some(false);
    rm.audit_log = false;
}

/// `challenge`, asking for a challenge of `level` (the connector's when
/// `None`): a client that passed one goes on, and the rule's message is not
/// logged; a page load without one is answered 403 with a new token in
/// `TX:challenge` and the level in `TX:challenge_level`, which the server
/// turns into the challenge page; anything else is denied as by `deny`. In a
/// phase after the request body (a rule updated by
/// `SecRuleUpdateActionById`; a rule is refused when it is loaded) no page
/// can be shown: denied.
fn run_challenge(level: Option<Level>, t: &mut Transaction<'_>, rule: &Rule, rm: &mut RuleMessage<'_>) {
    if rule.phase() > Phase::RequestBody {
        crate::ms_dbg!(t, 4, "Challenge: not in phase 1 or 2, where a page can answer the request: denied");
        return deny(t, rm);
    }
    match challenge::challenge(t, level) {
        Challenged::Passed => not_logged(rm),
        Challenged::Page(token, level) => {
            t.collections.tx.set(b"challenge", token.as_bytes());
            t.collections.tx.set(b"challenge_level", level.name().as_bytes());
            disrupt(t, rm, 403, None);
        }
        Challenged::Denied => deny(t, rm),
    }
}

/// `challenge` when the rule engine is not `On`: nothing is denied, and the
/// rule's message is not logged for a request the challenge would let
/// through, so that the log shows what would be challenged.
pub(crate) fn challenge_not_run(level: Option<Level>, t: &mut Transaction<'_>, rm: &mut RuleMessage<'_>) {
    let level = challenge::level_of(t, level);
    if challenge::lets_through(t, level) {
        not_logged(rm);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_script_not_found() {
        let err = RuleAction::exec("/nonexistent/msrs-script.lua").unwrap_err();
        assert!(err.starts_with("exec: Script not found: Looking at: '/nonexistent/msrs-script.lua'"), "{}", err);
    }
}
