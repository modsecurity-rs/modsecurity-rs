//! `ctl:` actions: settings changed, and rules or targets removed, for the
//! rest of one transaction (`ctl:ruleEngine=Off`,
//! `ctl:ruleRemoveTargetById=942100;ARGS:q`, ...).

use modsecurity_seclang::Ctl as Change;

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::rules_set::properties::{parse_xml_into_args, rule_engine_state_string};

/// What the action changes.
#[derive(Debug)]
pub struct Ctl(pub Change);

impl Action for Ctl {
    fn name(&self) -> &'static str {
        "ctl"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        match &self.0 {
            Change::RuleEngine(state) => crate::ms_dbg!(
                cx,
                8,
                "Setting SecRuleEngine to {} as requested by a ctl:ruleEngine action",
                rule_engine_state_string(Some(*state))
            ),
            Change::AuditEngine(status) => crate::ms_dbg!(
                cx,
                8,
                "Setting SecAuditEngine to {} as requested by a ctl:auditEngine action",
                *status as i32
            ),
            Change::ParseXmlIntoArgs(value) => crate::ms_dbg!(
                cx,
                8,
                "Setting SecParseXmlIntoArgs to {} as requested by a ctl:parseXmlIntoArgs action",
                parse_xml_into_args(*value).name()
            ),
            _ => {}
        }
        cx.change(&self.0);
    }
}
