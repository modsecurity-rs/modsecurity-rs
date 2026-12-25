//! What `ctl:` actions changed for one transaction: settings that take the
//! place of the rule set's, and the rules and targets they removed.

use std::ops::RangeInclusive;

use super::{BodyProcessor, Transaction};
use crate::audit_log::{AuditEngine, Parts, PartsChange};
use crate::rule::{Id, Rule};
use crate::rules_set::properties::{RuleEngine, XmlIntoArgs, rule_engine_state_string};
use crate::variables::variable::same_name;
use modsecurity_seclang::Ctl;

/// The settings rules changed for this transaction with `ctl:` (`None`:
/// the rule set's value applies), and the removals they asked for.
#[derive(Default)]
pub(crate) struct CtlOverrides {
    /// `ctl:ruleEngine`.
    pub(crate) rule_engine: Option<RuleEngine>,
    /// `ctl:requestBodyAccess`.
    pub(crate) request_body_access: Option<bool>,
    /// `ctl:parseXmlIntoArgs`.
    pub(crate) parse_xml_into_args: Option<XmlIntoArgs>,
    /// `ctl:auditEngine`.
    pub(crate) audit_engine: Option<AuditEngine>,
    /// `ctl:auditLogParts` changes, in rule order.
    pub(crate) audit_log_modifier: Vec<(PartsChange, Parts)>,
    /// `ctl:ruleRemoveById`: ranges of ids (of one id for a single one).
    pub(crate) rule_remove_by_id: Vec<RangeInclusive<Id>>,
    /// `ctl:ruleRemoveByTag`: the tags.
    pub(crate) rule_remove_by_tag: Vec<String>,
    /// `ctl:ruleRemoveTargetByTag`: (tag, target).
    pub(crate) rule_remove_target_by_tag: Vec<(String, String)>,
    /// `ctl:ruleRemoveTargetById`: (id, target).
    pub(crate) rule_remove_target_by_id: Vec<(Id, String)>,
    /// `ctl:removeScoreById`: ranges of ids (of one id for a single one).
    pub(crate) score_remove_by_id: Vec<RangeInclusive<Id>>,
}

impl CtlOverrides {
    /// Whether `ctl:ruleRemoveById` removed the rule with this id.
    pub(crate) fn removes_rule_id(&self, id: Option<Id>) -> bool {
        crate::rule::id_in(id, &self.rule_remove_by_id)
    }

    /// Whether `ctl:removeScoreById` removed the scores of the chain whose
    /// first rule has this id.
    pub(crate) fn removes_score_of_id(&self, id: Option<Id>) -> bool {
        crate::rule::id_in(id, &self.score_remove_by_id)
    }

    /// Whether `ctl:ruleRemoveByTag` removed `rule`: one of its tags
    /// expands, in `t`, to a removed tag.
    pub(crate) fn removes_rule_by_tag(&self, rule: &Rule, t: &Transaction<'_>) -> bool {
        self.rule_remove_by_tag.iter().any(|tag| rule.has_expanded_tag(tag, t))
    }

    /// Whether `ctl:ruleRemoveTargetById` or `...ByTag` removed the target
    /// `name` (`ARGS:foo`) from `rule`. Names are compared ignoring case
    /// ([`same_name`]).
    pub(crate) fn removes_target(&self, rule: &Rule, name: &[u8], t: &Transaction<'_>) -> bool {
        self.rule_remove_target_by_id
            .iter()
            .any(|(id, target)| rule.id == Some(*id) && same_name(target.as_bytes(), name))
            || self
                .rule_remove_target_by_tag
                .iter()
                .any(|(tag, target)| same_name(target.as_bytes(), name) && rule.has_expanded_tag(tag, t))
    }
}

impl Transaction<'_> {
    /// Makes the `change` of a `ctl:` action, for the rest of the
    /// transaction.
    pub(crate) fn change(&mut self, change: &Ctl) {
        match change {
            Ctl::RuleEngine(state) => {
                let state = Some(*state);
                let name = rule_engine_state_string(state);
                crate::debug_log!(self, 8, "Setting SecRuleEngine to {name} as requested by a ctl:ruleEngine action");
                self.ctl.rule_engine = state;
            }
            Ctl::AuditEngine(status) => {
                let number = *status as i32;
                crate::debug_log!(
                    self,
                    8,
                    "Setting SecAuditEngine to {number} as requested by a ctl:auditEngine action"
                );
                self.ctl.audit_engine = Some(*status);
            }
            Ctl::ParseXmlIntoArgs(value) => {
                let name = value.in_debug_log();
                crate::debug_log!(
                    self,
                    8,
                    "Setting SecParseXmlIntoArgs to {name} as requested by a ctl:parseXmlIntoArgs action"
                );
                self.ctl.parse_xml_into_args = Some(*value);
            }
            Ctl::AuditLogParts(change, parts) => self.ctl.audit_log_modifier.push((*change, *parts)),
            Ctl::RequestBodyAccess(access) => self.ctl.request_body_access = Some(*access),
            Ctl::RequestBodyProcessor(processor) => self.set_request_body_processor(*processor),
            Ctl::ForceRequestBodyVariable => {}
            Ctl::RemoveById(ids) => self.ctl.rule_remove_by_id.extend_from_slice(ids),
            Ctl::RemoveByTag(tag) => self.ctl.rule_remove_by_tag.push(tag.clone()),
            Ctl::RemoveTargetById(id, target) => self.ctl.rule_remove_target_by_id.push((*id, target.clone())),
            Ctl::RemoveTargetByTag(tag, target) => {
                self.ctl.rule_remove_target_by_tag.push((tag.clone(), target.clone()));
            }
            Ctl::RemoveScoreById(ids) => self.ctl.score_remove_by_id.extend_from_slice(ids),
        }
    }

    /// `ctl:requestBodyProcessor`: the processor, and `REQBODY_PROCESSOR`
    /// set to its name. JSON and XML are chosen over what the
    /// `Content-Type` says; `URLENCODED` only replaces what it says, so it
    /// does not undo a JSON or XML chosen before (as in C++).
    fn set_request_body_processor(&mut self, processor: BodyProcessor) {
        let body = &mut self.body;
        let choice = match processor {
            BodyProcessor::UrlEncoded => &mut body.from_content_type,
            _ => &mut body.chosen,
        };
        *choice = Some(processor);
        let offset = self.vars.offset;
        self.vars.reqbody_processor.set(processor.name().as_bytes(), offset);
    }
}
