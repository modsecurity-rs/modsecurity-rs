//! The actions by their SecLang names: what the configuration parser
//! builds from `name` or `name:value`.
//!
//! [`plain`] has the actions with a plain value (and those without one),
//! [`with_macros`] the ones whose value is a string with macros. `setvar`
//! and `initcol` have a grammar of their own and are built by the parser.

use crate::actions::logging::Logging;
use crate::actions::rule_action::RuleAction;
use crate::actions::sanitize::Sanitize;
use crate::actions::set_identifier::{Identifier, SetIdentifier};
use crate::actions::transformation::{Transformation, TransformationKind};
use crate::actions::{self, ctl, disruptive};
use crate::rule::RuleProperty;
use crate::run_time_string::RunTimeString;

/// An action of a rule as the parser builds it: a property of the rule
/// (`id`, `phase`, ...), a transformation, or any other action.
#[derive(Debug)]
pub(crate) enum ParsedAction {
    Property(RuleProperty),
    Action(RuleAction),
    Transformation(Transformation),
}

#[cfg(test)]
impl ParsedAction {
    pub(crate) fn name(&self) -> &str {
        match self {
            ParsedAction::Property(p) => p.name(),
            ParsedAction::Action(a) => a.name(),
            ParsedAction::Transformation(t) => t.name(),
        }
    }
}

/// An action (not a transformation) as the parser builds it.
pub(crate) fn other(a: impl Into<RuleAction>) -> ParsedAction {
    ParsedAction::Action(a.into())
}

/// The actions of a rule, sorted: its properties, its run time actions
/// and its transformations.
#[derive(Debug, Default)]
pub struct RuleActions {
    pub properties: Vec<RuleProperty>,
    pub actions: Vec<RuleAction>,
    pub transformations: Vec<Transformation>,
}

/// Sorts the actions of a rule.
pub(crate) fn split_actions(list: Vec<ParsedAction>) -> RuleActions {
    let mut out = RuleActions::default();
    for i in list {
        match i {
            ParsedAction::Property(p) => out.properties.push(p),
            ParsedAction::Action(a) => out.actions.push(a),
            ParsedAction::Transformation(t) => out.transformations.push(t),
        }
    }
    out
}

/// The action `name` whose value is the string with macros `z` (`msg`,
/// `logdata`, `tag`, `setenv`, `setrsc`, `setsid`, `setuid`, `expirevar`,
/// `redirect`: the names of the grammar's `macro_name`).
pub(crate) fn with_macros(name: &str, z: RunTimeString) -> Result<ParsedAction, String> {
    let a = match name.to_ascii_lowercase().as_str() {
        "expirevar" => actions::expire_var::ExpireVar::new(z).into(),
        "logdata" => RuleAction::LogData(actions::log_data::LogData::new(z)),
        "msg" => RuleAction::Msg(actions::msg::Msg::new(z)),
        "redirect" => disruptive::redirect::Redirect::new(z).into(),
        "setenv" => actions::set_env::SetEnv::new(z).into(),
        "setrsc" => SetIdentifier::new(Identifier::Resource, z).into(),
        "setsid" => SetIdentifier::new(Identifier::Session, z).into(),
        "setuid" => SetIdentifier::new(Identifier::User, z).into(),
        "tag" => RuleAction::Tag(actions::tag::Tag::new(z)),
        _ => return Err(format!("Expecting an action, got: {name}")),
    };
    Ok(ParsedAction::Action(a))
}

// ---------------------------------------------------------------------------
// Actions with a plain value
// ---------------------------------------------------------------------------

/// Why an action was not built.
enum Refused {
    /// There is no such action, or it does not take a value written this
    /// way (`deny:1`, `status:'403'`).
    Unexpected,
    /// The action read the value and refuses it: its message.
    Message(String),
}

impl From<String> for Refused {
    fn from(message: String) -> Self {
        Refused::Message(message)
    }
}

/// The text of a quoted value (`'...'`).
fn unquote(v: &str) -> Option<&str> {
    v.strip_prefix('\'')?.strip_suffix('\'')
}

/// The value without its quotes, when it has them.
fn unquoted(v: &str) -> &str {
    unquote(v).unwrap_or(v)
}

fn is_number(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())
}

/// Some text, quoted or not: the text.
fn text(value: Option<&str>) -> Result<&str, Refused> {
    value.map(unquoted).filter(|v| !v.is_empty()).ok_or(Refused::Unexpected)
}

/// Some text in quotes: the text.
fn quoted(value: Option<&str>) -> Result<&str, Refused> {
    value.and_then(unquote).filter(|v| !v.is_empty()).ok_or(Refused::Unexpected)
}

/// Some text that does not start with a quote.
fn word(value: Option<&str>) -> Result<&str, Refused> {
    value.filter(|v| !v.is_empty() && !v.starts_with('\'')).ok_or(Refused::Unexpected)
}

/// A number, not quoted.
fn number(value: Option<&str>) -> Result<&str, Refused> {
    value.filter(|v| is_number(v)).ok_or(Refused::Unexpected)
}

/// The action `a`, which takes no value.
fn bare(value: Option<&str>, a: impl Into<RuleAction>) -> Result<ParsedAction, Refused> {
    match value {
        None => Ok(other(a)),
        Some(_) => Err(Refused::Unexpected),
    }
}

/// An action of ModSecurity v2 that takes no value and is not implemented.
fn unsupported(value: Option<&str>, name: &str) -> Result<ParsedAction, Refused> {
    match value {
        None => Err(Refused::Message(format!("Action: {} is not yet supported.", name))),
        Some(_) => Err(Refused::Unexpected),
    }
}

/// `t:NAME` or `t:lua:SCRIPT`; `text` is the whole action, the name the
/// transformation keeps.
fn transformation(value: Option<&str>, text: &str) -> Result<Transformation, Refused> {
    let value = value.ok_or(Refused::Unexpected)?;
    match value.split_at_checked(4) {
        Some((lua, script)) if lua.eq_ignore_ascii_case("lua:") => Ok(Transformation::lua(script, text)?),
        _ => {
            let kind = TransformationKind::from_name(value).ok_or(Refused::Unexpected)?;
            Ok(Transformation::new(kind, text))
        }
    }
}

/// The action `name` (lower case) with `value`, what follows its `:`.
/// Each action says how its value is written and reads it, once.
fn build(name: &str, value: Option<&str>, whole: &str) -> Result<ParsedAction, Refused> {
    use ParsedAction::Property;
    Ok(match name {
        "accuracy" => Property(RuleProperty::accuracy(text(value)?)?),
        "allow" => other(disruptive::allow::Allow::new(value.map(|v| word(Some(v))).transpose()?)?),
        "append" => unsupported(value, "Append")?,
        "auditlog" => bare(value, Logging::AuditLog)?,
        "block" => bare(value, actions::block::Block)?,
        "capture" => bare(value, actions::capture::Capture)?,
        "challenge" => other(disruptive::challenge::Challenge::new(value.map(|v| word(Some(v))).transpose()?)?),
        "chain" if value.is_none() => Property(RuleProperty::Chain),
        "ctl" => other(ctl::parse(value.unwrap_or("")).ok_or(Refused::Unexpected)??),
        "deny" => bare(value, disruptive::deny::Deny)?,
        "deprecatevar" => unsupported(value, "DeprecateVar")?,
        "drop" => bare(value, disruptive::drop::Drop)?,
        "exec" => other(actions::exec::Exec::new(quoted(value).or_else(|_| word(value))?)?),
        "id" => Property(RuleProperty::id(text(value)?)?),
        "log" => bare(value, Logging::Log)?,
        "maturity" => Property(RuleProperty::maturity(text(value)?)?),
        "multimatch" => bare(value, actions::multi_match::MultiMatch)?,
        "noauditlog" => bare(value, Logging::NoAuditLog)?,
        "nolog" => bare(value, Logging::NoLog)?,
        "pass" => bare(value, disruptive::pass::Pass)?,
        "pause" => unsupported(value, "Pause")?,
        "phase" => Property(RuleProperty::phase(text(value)?)?),
        "prepend" => unsupported(value, "Prepend")?,
        "proxy" => unsupported(value, "Proxy")?,
        "rev" => match text(value)? {
            rev if rev.contains([',', '\'']) => return Err(Refused::Unexpected),
            rev => Property(RuleProperty::Rev(rev.to_string())),
        },
        "sanitisearg" | "sanitizearg" => other(Sanitize::argument(text(value)?)),
        "sanitisematched" | "sanitizematched" => bare(value, Sanitize::matched())?,
        "sanitisematchedbytes" | "sanitizematchedbytes" => {
            let (keep_start, keep_end) = match value {
                None => (0, 0),
                Some(v) => actions::sanitize::keep_counts(unquoted(v)).ok_or(Refused::Unexpected)?,
            };
            other(Sanitize::matched_bytes(keep_start, keep_end))
        }
        "sanitiserequestheader" | "sanitizerequestheader" => other(Sanitize::request_header(text(value)?)),
        "sanitiseresponseheader" | "sanitizeresponseheader" => other(Sanitize::response_header(text(value)?)),
        "severity" => other(actions::severity::Severity::new(text(value)?)?),
        "skip" => other(actions::skip::Skip::new(number(value)?)?),
        "skipafter" => other(actions::skip_after::SkipAfter::new(word(value)?)),
        "status" => other(actions::status::Status::new(number(value)?)?),
        "t" => ParsedAction::Transformation(transformation(value, whole)?),
        "ver" => Property(RuleProperty::Ver(quoted(value)?.to_string())),
        "xmlns" => other(actions::xmlns::XmlNs::new(word(value)?)?),
        _ => return Err(Refused::Unexpected),
    })
}

/// An action other than `setvar`, `initcol` and the actions with macros:
/// `text` is the whole action as written (`name` or `name:value`). The
/// error is the message to report.
pub(crate) fn plain(name: &str, text: &str) -> Result<ParsedAction, String> {
    let value = text.split_once(':').map(|(_, v)| v);
    build(&name.to_ascii_lowercase(), value, text).map_err(|refused| match refused {
        Refused::Unexpected => format!("Expecting an action, got: {}", text),
        Refused::Message(message) => message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_an_action_takes() {
        let built = |name: &str, text: &str| plain(name, text).map(|a| a.name().to_string());
        let invalid = |text: &str| Err(format!("Expecting an action, got: {text}"));
        assert_eq!(built("deny", "deny"), Ok("deny".to_string()));
        assert_eq!(built("DENY", "DENY"), Ok("deny".to_string()));
        assert_eq!(built("skipafter", "skipafter:END"), Ok("skipAfter".to_string()));
        assert_eq!(built("sanitiseArg", "sanitiseArg:p"), Ok("sanitizeArg".to_string()));
        assert_eq!(built("deny", "deny:1"), invalid("deny:1"));
        assert_eq!(built("status", "status:403"), Ok("status".to_string()));
        assert_eq!(built("status", "status:'403'"), invalid("status:'403'"));
        assert_eq!(built("id", "id:'7'"), Ok("id".to_string()));
        assert_eq!(built("allow", "allow:Phase"), Ok("allow".to_string()));
        assert_eq!(built("allow", "allow:"), invalid("allow:"));
        assert_eq!(built("exec", "exec:"), invalid("exec:"));
        assert_eq!(built("sanitizeMatchedBytes", "sanitizeMatchedBytes:'1/2'"), Ok("sanitizeMatchedBytes".to_string()));
        assert_eq!(built("sanitizeMatchedBytes", "sanitizeMatchedBytes:1"), invalid("sanitizeMatchedBytes:1"));
        // A value written as the action takes it and that it refuses: the
        // action says why.
        let refused = |text: &str| plain(text.split(':').next().unwrap(), text).unwrap_err();
        assert_eq!(refused("allow:foo"), "Allow: if specified, the parameter must be: phase, request");
        assert_eq!(refused("phase:foo"), "Unknown phase: foo");
        assert_eq!(refused("phase:7"), "Unknown phase: 7");
        assert_eq!(refused("severity:'Foo'"), "Severity: The input \"foo\" is not a number.");
        assert_eq!(refused("id:abc"), "The input \"abc\" does not seems to be a valid rule id.");
        assert_eq!(refused("status:99999"), "Not a valid number: 99999");
        // A quote that is not closed is part of the value.
        assert_eq!(refused("accuracy:'5"), "Accuracy: The input \"'5\" is not a number.");
        assert_eq!(built("ver", "ver:1"), invalid("ver:1"));
        assert_eq!(built("rev", "rev:'a,b'"), invalid("rev:'a,b'"));
        assert_eq!(built("t", "t:lowercase"), Ok("t:lowercase".to_string()));
        assert_eq!(built("t", "t:nosuch"), invalid("t:nosuch"));
        assert_eq!(built("pause", "pause"), Err("Action: Pause is not yet supported.".to_string()));
        assert_eq!(built("pause", "pause:1"), invalid("pause:1"));
        assert_eq!(built("nosuch", "nosuch"), invalid("nosuch"));
        assert_eq!(built("ctl", "ctl:ruleEngine=Off"), Ok("ctl".to_string()));
        assert_eq!(built("ctl", "ctl:ruleEngine=Maybe"), invalid("ctl:ruleEngine=Maybe"));
        assert_eq!(built("ctl", "ctl:ruleEngine"), invalid("ctl:ruleEngine"));
        assert_eq!(built("ctl", "ctl:auditLogParts=+E"), Ok("ctl".to_string()));
        assert_eq!(built("ctl", "ctl:auditLogParts=E"), invalid("ctl:auditLogParts=E"));
    }
}
