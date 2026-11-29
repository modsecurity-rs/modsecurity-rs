//! `ctl:` actions: settings changed, and rules or targets removed, for the
//! rest of one transaction (`ctl:ruleEngine=Off`,
//! `ctl:ruleRemoveTargetById=942100;ARGS:q`, ...).

use std::ops::RangeInclusive;

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::audit_log::{AuditLogStatus, Parts, PartsChange};
use crate::parser::syntax::value::is_audit_part;
use crate::rule::Id;
use crate::rules_set::properties::{
    ParseXmlIntoArgs, RuleEngine, config_xml_parse_xml_into_args_string, rule_engine_state_string,
};
use crate::transaction::{RequestBodyProcessor, RequestBodyType};
use crate::utils::string::split_str;

/// A `ctl:` action.
#[derive(Debug)]
pub struct Ctl {
    /// The name the debug log prints: as written in the rule, but `ctl`
    /// for `ruleEngine`, `auditEngine` and `parseXmlIntoArgs` (as in C++).
    name: String,
    change: Change,
}

/// What a `ctl:` action changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    RuleEngine(RuleEngine),
    AuditEngine(AuditLogStatus),
    AuditLogParts(PartsChange, Parts),
    ParseXmlIntoArgs(ParseXmlIntoArgs),
    RequestBodyAccess(bool),
    RequestBodyProcessor(BodyProcessor),
    /// `ruleRemoveById`: ids and ranges.
    RemoveById(Vec<RangeInclusive<Id>>),
    RemoveByTag(String),
    /// `ruleRemoveTargetById`: the rule and the target.
    RemoveTargetById(Id, String),
    /// `ruleRemoveTargetByTag`: the tag and the target.
    RemoveTargetByTag(String, String),
}

/// The processors `ctl:requestBodyProcessor` selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyProcessor {
    Json,
    Xml,
    UrlEncoded,
}

/// What [`parse`] makes of a `ctl:` option.
pub(crate) enum Parsed {
    Ctl(Ctl),
    /// `forceRequestBodyVariable`: accepted, and does nothing.
    Inert,
}

/// The `ctl:` action whose option is `option` (`<name>=<value>`); `ctl` is
/// the action name as written. `None` when the name is not a `ctl` option
/// or does not take the value; an error when the value of a removal does
/// not parse.
pub(crate) fn parse(ctl: &str, option: &str) -> Option<Result<Parsed, String>> {
    let (name, value) = option.split_once('=')?;
    let is = |v: &str| value.eq_ignore_ascii_case(v);
    let choice = |choices: &[(&str, Change)]| choices.iter().find(|(v, _)| is(v)).map(|(_, c)| c.clone());
    let change = match name.to_ascii_lowercase().as_str() {
        "auditengine" => choice(&[
            ("on", Change::AuditEngine(AuditLogStatus::On)),
            ("off", Change::AuditEngine(AuditLogStatus::Off)),
            ("relevantonly", Change::AuditEngine(AuditLogStatus::RelevantOnly)),
        ])?,
        "auditlogparts" => match value.as_bytes() {
            // Only `+` adds; `|` is accepted and removes, as `-` does (see
            // PLAN.md).
            [sign @ (b'+' | b'|' | b'-'), letters @ ..]
                if !letters.is_empty() && letters.iter().all(|&c| is_audit_part(c)) =>
            {
                let change = if *sign == b'+' { PartsChange::Add } else { PartsChange::Remove };
                Change::AuditLogParts(change, Parts::from_letters(&value[1..]))
            }
            _ => return None,
        },
        "requestbodyprocessor" => choice(&[
            ("json", Change::RequestBodyProcessor(BodyProcessor::Json)),
            ("xml", Change::RequestBodyProcessor(BodyProcessor::Xml)),
            ("urlencoded", Change::RequestBodyProcessor(BodyProcessor::UrlEncoded)),
        ])?,
        "forcerequestbodyvariable" if is("on") || is("off") => return Some(Ok(Parsed::Inert)),
        "parsexmlintoargs" => choice(&[
            ("on", Change::ParseXmlIntoArgs(ParseXmlIntoArgs::On)),
            ("off", Change::ParseXmlIntoArgs(ParseXmlIntoArgs::Off)),
            ("onlyargs", Change::ParseXmlIntoArgs(ParseXmlIntoArgs::OnlyArgs)),
        ])?,
        "requestbodyaccess" => {
            choice(&[("on", Change::RequestBodyAccess(true)), ("off", Change::RequestBodyAccess(false))])?
        }
        "ruleengine" => choice(&[
            ("on", Change::RuleEngine(RuleEngine::Enabled)),
            ("off", Change::RuleEngine(RuleEngine::Disabled)),
            ("detectiononly", Change::RuleEngine(RuleEngine::DetectionOnly)),
        ])?,
        by @ ("ruleremovebyid" | "ruleremovebytag" | "ruleremovetargetbyid" | "ruleremovetargetbytag")
            if !value.is_empty() && value.bytes().all(is_remove_rule_by) =>
        {
            let change = match by {
                "ruleremovebyid" => crate::rule::id::parse_list(value).map(Change::RemoveById),
                "ruleremovebytag" => Ok(Change::RemoveByTag(value.to_string())),
                "ruleremovetargetbyid" => rule_and_target(value, "ID").and_then(|(id, target)| {
                    crate::rule::id::parse(&id)
                        .map(|id| Change::RemoveTargetById(id, target))
                        .ok_or_else(|| format!("Not able to convert '{id}' into a number"))
                }),
                _ => rule_and_target(value, "TAG").map(|(tag, target)| Change::RemoveTargetByTag(tag, target)),
            };
            return Some(change.map(|change| Parsed::Ctl(Ctl::new(ctl, change))));
        }
        _ => return None,
    };
    Some(Ok(Parsed::Ctl(Ctl::new(ctl, change))))
}

/// Whether `c` may appear in the value of a `ctl:ruleRemoveById`,
/// `ctl:ruleRemoveByTag`, `ctl:ruleRemoveTargetById` or
/// `ctl:ruleRemoveTargetByTag` action.
fn is_remove_rule_by(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_-.*/:;$@=()[]'".contains(&c)
}

/// `<rule>;<target>` of `ruleRemoveTarget*` (`what` is `ID` or `TAG`, for
/// the error); anything after a second `;` is ignored.
fn rule_and_target(value: &str, what: &str) -> Result<(String, String), String> {
    let mut parts = split_str(value, ';').into_iter();
    match (parts.next(), parts.next()) {
        (Some(rule), Some(target)) => Ok((rule, target_name(target))),
        _ => Err(format!("{value} is not a valid '{what};VARIABLE'")),
    }
}

/// The variable a `ctl:ruleRemoveTarget*` action names, as a rule's
/// targets read it: a key in single quotes is inside them (`ARGS:'a'` is
/// `ARGS:a`).
fn target_name(target: String) -> String {
    let Some(sep) = target.find([':', '.']) else {
        return target;
    };
    match target[sep + 1..].strip_prefix('\'').and_then(|k| k.strip_suffix('\'')) {
        Some(key) if !key.is_empty() => format!("{}{}", &target[..=sep], key),
        _ => target,
    }
}

impl Ctl {
    fn new(written: &str, change: Change) -> Self {
        let name = match change {
            Change::RuleEngine(_) | Change::AuditEngine(_) | Change::ParseXmlIntoArgs(_) => "ctl",
            _ => written,
        };
        Ctl { name: name.to_string(), change }
    }

    /// What the action changes.
    pub fn change(&self) -> &Change {
        &self.change
    }
}

impl Action for Ctl {
    fn name(&self) -> &str {
        &self.name
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        match &self.change {
            Change::RuleEngine(state) => {
                crate::ms_dbg!(
                    cx,
                    8,
                    "Setting SecRuleEngine to {} as requested by a ctl:ruleEngine action",
                    rule_engine_state_string(Some(*state))
                );
                cx.set_rule_engine(*state);
            }
            Change::AuditEngine(status) => {
                crate::ms_dbg!(
                    cx,
                    8,
                    "Setting SecAuditEngine to {} as requested by a ctl:auditEngine action",
                    *status as i32
                );
                cx.set_audit_engine(*status);
            }
            Change::AuditLogParts(change, parts) => cx.change_audit_log_parts(*change, *parts),
            Change::ParseXmlIntoArgs(value) => {
                crate::ms_dbg!(
                    cx,
                    8,
                    "Setting SecParseXmlIntoArgs to {} as requested by a ctl:parseXmlIntoArgs action",
                    config_xml_parse_xml_into_args_string(Some(*value))
                );
                cx.set_parse_xml_into_args(*value);
            }
            Change::RequestBodyAccess(access) => cx.set_request_body_access(*access),
            Change::RequestBodyProcessor(BodyProcessor::Json) => {
                cx.set_request_body_processor(RequestBodyProcessor::Json, b"JSON")
            }
            Change::RequestBodyProcessor(BodyProcessor::Xml) => {
                cx.set_request_body_processor(RequestBodyProcessor::Xml, b"XML")
            }
            Change::RequestBodyProcessor(BodyProcessor::UrlEncoded) => {
                cx.set_request_body_type(RequestBodyType::UrlEncoded, b"URLENCODED")
            }
            Change::RemoveById(ids) => cx.remove_rules_by_id(ids),
            Change::RemoveByTag(tag) => cx.remove_rules_by_tag(tag.clone()),
            Change::RemoveTargetById(id, target) => cx.remove_target_by_id(*id, target.clone()),
            Change::RemoveTargetByTag(tag, target) => cx.remove_target_by_tag(tag.clone(), target.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::block::test_support::*;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::transaction::Transaction;

    /// The `ctl` action of `option`, as written by `written`.
    fn ctl(written: &str, option: &str) -> Ctl {
        match parse(written, option) {
            Some(Ok(Parsed::Ctl(c))) => c,
            _ => panic!("not a ctl action: {option}"),
        }
    }

    fn error(option: &str) -> String {
        match parse("ctl", option) {
            Some(Err(e)) => e,
            _ => panic!("no error for {option}"),
        }
    }

    fn run(options: &[&str], t: &mut Transaction<'_>) {
        let r = rule(vec![]);
        let mut rm = RuleMessage::new(&r);
        for option in options {
            ctl("ctl", option).evaluate(&mut ActionContext::new(t, &r, &mut rm));
        }
    }

    #[test]
    fn settings() {
        let ms = ModSecurity::new();
        let rules = rules();
        let mut t = Transaction::new(&ms, &rules, None);
        assert_eq!(ctl("CTL", "ruleEngine=DetectionOnly").name(), "ctl");
        assert_eq!(ctl("CTL", "requestBodyAccess=Off").name(), "CTL");

        run(&["ruleEngine=DetectionOnly"], &mut t);
        assert_eq!(t.ctl.rule_engine, Some(RuleEngine::DetectionOnly));
        assert!(has_log(&t, "Setting SecRuleEngine to DetectionOnly as requested by a ctl:ruleEngine action"));
        run(&["auditEngine=RelevantOnly"], &mut t);
        assert_eq!(t.ctl.audit_engine, Some(AuditLogStatus::RelevantOnly));
        assert!(has_log(&t, "Setting SecAuditEngine to 3 as requested by a ctl:auditEngine action"));
        run(&["parseXmlIntoArgs=OnlyArgs"], &mut t);
        assert_eq!(t.ctl.parse_xml_into_args, Some(ParseXmlIntoArgs::OnlyArgs));
        assert!(has_log(&t, "Setting SecParseXmlIntoArgs to OnlyArgs as requested by a ctl:parseXmlIntoArgs action"));
        run(&["requestBodyAccess=Off"], &mut t);
        assert_eq!(t.ctl.request_body_access, Some(false));
        run(&["requestBodyAccess=On"], &mut t);
        assert_eq!(t.ctl.request_body_access, Some(true));
        run(&["auditLogParts=+E", "auditLogParts=-HK"], &mut t);
        assert_eq!(
            t.ctl.audit_log_modifier,
            vec![(PartsChange::Add, Parts::E), (PartsChange::Remove, Parts::H | Parts::K)]
        );
        run(&["requestBodyProcessor=JSON"], &mut t);
        assert_eq!(t.body.request_body_processor, Some(RequestBodyProcessor::Json));
        assert_eq!(t.vars.reqbody_processor.value(), b"JSON");
        run(&["requestBodyProcessor=XML"], &mut t);
        assert_eq!(t.body.request_body_processor, Some(RequestBodyProcessor::Xml));
        run(&["requestBodyProcessor=URLENCODED"], &mut t);
        assert_eq!(t.body.request_body_type, Some(RequestBodyType::UrlEncoded));
        assert_eq!(t.vars.reqbody_processor.value(), b"URLENCODED");
    }

    #[test]
    fn options_that_are_not_ctl_actions() {
        for option in
            ["ruleEngine=Maybe", "auditLogParts=+", "auditLogParts=E", "requestBodyAccess=", "noSuch=On", "ruleEngine"]
        {
            assert!(parse("ctl", option).is_none(), "{option}");
        }
        assert!(matches!(parse("ctl", "forceRequestBodyVariable=On"), Some(Ok(Parsed::Inert))));
    }

    #[test]
    fn invalid_removals() {
        assert_eq!(error("ruleRemoveById=a"), "Not a number or range: a");
        assert_eq!(error("ruleRemoveById=x-2"), "Not a number: x");
        assert_eq!(error("ruleRemoveById=1-y"), "Not a number: y");
        assert_eq!(error("ruleRemoveById=5-2"), "Invalid range: 5-2");
        assert_eq!(error("ruleRemoveTargetById=1"), "1 is not a valid 'ID;VARIABLE'");
        assert_eq!(error("ruleRemoveTargetById=a;ARGS"), "Not able to convert 'a' into a number");
        assert_eq!(error("ruleRemoveTargetByTag=t"), "t is not a valid 'TAG;VARIABLE'");
    }

    #[test]
    fn removals() {
        let ms = ModSecurity::new();
        let rules = rules();
        let mut t = Transaction::new(&ms, &rules, None);
        run(
            &[
                "ruleRemoveById=1",
                "ruleRemoveById=10-20",
                "ruleRemoveByTag=attack-sqli",
                "ruleRemoveTargetById=981260;ARGS:foo",
                "ruleRemoveTargetByTag=CRS;REQUEST_HEADERS:x",
            ],
            &mut t,
        );
        assert_eq!(t.ctl.rule_remove_by_id, vec![1..=1, 10..=20]);
        assert_eq!(t.ctl.rule_remove_by_tag, vec!["attack-sqli".to_string()]);
        assert_eq!(t.ctl.rule_remove_target_by_id, vec![(981260, "ARGS:foo".to_string())]);
        assert_eq!(t.ctl.rule_remove_target_by_tag, vec![("CRS".to_string(), "REQUEST_HEADERS:x".to_string())]);
    }
}
