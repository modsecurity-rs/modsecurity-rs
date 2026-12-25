//! The actions of a rule: what each is, with its value read.
//!
//! The grammar reads the actions whose value may hold macros (`msg`,
//! `setvar`, ...) into their parts. The value of every other one is a
//! text, which [`from_seclang`] reads: each action says how its value is written
//! (in quotes, as a word, as a number) and what it may be.

use std::ops::RangeInclusive;

use crate::TransformationName;
use crate::values::{self, *};
use crate::{Piece, VariableName};

/// A string that may hold macros: its texts and its macros, in order.
pub type MacroString<'a> = Vec<Piece<'a>>;

/// What an action is.
#[derive(Debug)]
pub enum ActionKind<'a> {
    // What a rule says of itself.
    Id(Id),
    Phase(Phase),
    Rev(String),
    Ver(String),
    Accuracy(u8),
    Maturity(u8),
    /// The rule that comes next in the configuration continues this one.
    Chain,

    /// `t:name`: the transformation, and `t:name` as the rule writes it.
    Transformation(TransformationName, String),
    /// `t:lua:script`: the script, and the action as the rule writes it.
    LuaTransformation(String, String),

    // The disruptive actions, and what they answer.
    Allow(Allow),
    /// Does what the `SecDefaultAction` of the phase says to do.
    Block,
    /// Of the level given, if any.
    Challenge(Option<Level>),
    Deny,
    Drop,
    Pass,
    Redirect(MacroString<'a>),
    Status(u16),

    // Logs.
    AuditLog,
    NoAuditLog,
    Log,
    NoLog,
    LogData(MacroString<'a>),
    Msg(MacroString<'a>),
    Severity(u8),
    Tag(MacroString<'a>),
    SanitizeArg(String),
    SanitizeRequestHeader(String),
    SanitizeResponseHeader(String),
    SanitizeMatched,
    /// Of what the rule matched, the first and the last bytes are kept.
    SanitizeMatchedBytes {
        keep_start: usize,
        keep_end: usize,
    },

    // Variables.
    Capture,
    /// `collection.variable=seconds`, once its macros are expanded.
    ExpireVar(MacroString<'a>),
    /// `initcol:collection=key`.
    InitCol {
        collection: Persistent,
        key: MacroString<'a>,
    },
    SetEnv(MacroString<'a>),
    SetRsc(MacroString<'a>),
    SetSid(MacroString<'a>),
    SetUid(MacroString<'a>),
    SetVar {
        collection: Collection,
        key: MacroString<'a>,
        change: VariableChange<'a>,
    },

    // The evaluation.
    Ctl(Ctl),
    /// The path of a script.
    Exec(String),
    MultiMatch,
    /// How many rules.
    Skip(usize),
    /// The name of a `SecMarker`.
    SkipAfter(String),
    XmlNs {
        prefix: String,
        uri: String,
    },
}

/// What `setvar` does to its variable.
#[derive(Debug)]
pub enum VariableChange<'a> {
    /// `=value`.
    Set(MacroString<'a>),
    /// `=+value`.
    Add(MacroString<'a>),
    /// `=-value`.
    Subtract(MacroString<'a>),
    /// The variable alone: it is 1.
    One,
    /// `!` before the variable: it is removed.
    Unset,
}

/// What a `ctl` action changes, for the rest of the transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ctl {
    AuditEngine(AuditEngine),
    AuditLogParts(PartsChange, Parts),
    /// `forceRequestBodyVariable`: accepted, and does nothing.
    ForceRequestBodyVariable,
    ParseXmlIntoArgs(XmlIntoArgs),
    /// `ruleRemoveById`: ids and ranges.
    RemoveById(Vec<RangeInclusive<Id>>),
    RemoveByTag(String),
    /// `removeScoreById`: ids and ranges, separated by `;`.
    RemoveScoreById(Vec<RangeInclusive<Id>>),
    /// `ruleRemoveTargetById`: the rule and the target.
    RemoveTargetById(Id, String),
    /// `ruleRemoveTargetByTag`: the tag and the target.
    RemoveTargetByTag(String, String),
    RequestBodyAccess(bool),
    RequestBodyProcessor(BodyProcessor),
    RuleEngine(RuleEngine),
}

impl ActionKind<'_> {
    /// The name of an action that says what a rule is, not what it does.
    pub fn property(&self) -> Option<&'static str> {
        Some(match self {
            ActionKind::Id(_) => "id",
            ActionKind::Phase(_) => "phase",
            ActionKind::Rev(_) => "rev",
            ActionKind::Ver(_) => "ver",
            ActionKind::Accuracy(_) => "accuracy",
            ActionKind::Maturity(_) => "maturity",
            ActionKind::Chain => "chain",
            _ => return None,
        })
    }
}

/// Why an action is not one.
enum Refused {
    /// There is no such action, or it does not take a value written this
    /// way (`deny:1`, `status:'403'`).
    Unexpected,
    /// The action does not take this value: the message.
    Message(String),
}

impl From<String> for Refused {
    fn from(message: String) -> Self {
        Refused::Message(message)
    }
}

/// The value of an action, when it has one.
#[derive(Clone, Copy)]
struct Value<'a> {
    text: Option<&'a str>,
    /// Whether `text` is as SecLang writes it, with the quotes that are not
    /// part of the value. Otherwise `text` is the value.
    written: bool,
}

impl<'a> Value<'a> {
    /// The text of a value written in quotes (`'...'`).
    fn unquote(self) -> Option<&'a str> {
        match self.text {
            Some(v) if self.written => v.strip_prefix('\'')?.strip_suffix('\''),
            v => v,
        }
    }

    /// The value without its quotes, when it is written with them.
    fn unquoted(self) -> Option<&'a str> {
        self.unquote().or(self.text)
    }

    /// Some text, in quotes or not: the text.
    fn text(self) -> Result<&'a str, Refused> {
        self.unquoted().filter(|v| !v.is_empty()).ok_or(Refused::Unexpected)
    }

    /// Some text in quotes: the text.
    fn quoted(self) -> Result<&'a str, Refused> {
        self.unquote().filter(|v| !v.is_empty()).ok_or(Refused::Unexpected)
    }

    /// Some text that is not written in quotes.
    fn word(self) -> Result<&'a str, Refused> {
        self.text.filter(|v| !v.is_empty() && !(self.written && v.starts_with('\''))).ok_or(Refused::Unexpected)
    }

    /// Decimal digits, not in quotes.
    fn digits(self) -> Result<&'a str, Refused> {
        self.text.filter(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())).ok_or(Refused::Unexpected)
    }

    /// The action `kind`, which takes no value.
    fn without_value(self, kind: ActionKind<'static>) -> Result<ActionKind<'static>, Refused> {
        if self.text.is_none() { Ok(kind) } else { Err(Refused::Unexpected) }
    }

    /// The action `name` of ModSecurity 2, which takes no value here and
    /// is not implemented.
    fn unsupported(self, name: &str) -> Result<ActionKind<'static>, Refused> {
        self.without_value(ActionKind::Pass)?;
        Err(Refused::Message(format!("Action: {name} is not yet supported.")))
    }
}

/// The action written `text` (`name` or `name:value`), whose name is
/// `name`, or the message of the error.
pub(crate) fn from_seclang(name: &str, text: &str) -> Result<ActionKind<'static>, String> {
    let value = Value { text: text.split_once(':').map(|(_, v)| v), written: true };
    read(name, value, text)
}

/// The action `name` with `value` as it is, without the quotes of SecLang
/// (`ver` and `OWASP_CRS/4.8`, `status` and `403`, `deny` and no value).
pub(crate) fn from_value(name: &str, value: Option<&str>) -> Result<ActionKind<'static>, String> {
    let whole = match value {
        Some(value) => format!("{name}:{value}"),
        None => name.to_string(),
    };
    read(name, Value { text: value, written: false }, &whole)
}

/// What the action `name` is with its value, when that is a string with
/// macros; `None` when it is not one of those.
pub(crate) fn with_macros<'a>(name: &str) -> Option<fn(MacroString<'a>) -> ActionKind<'a>> {
    Some(match name.to_ascii_lowercase().as_str() {
        "expirevar" => ActionKind::ExpireVar,
        "logdata" => ActionKind::LogData,
        "msg" => ActionKind::Msg,
        "redirect" => ActionKind::Redirect,
        "setenv" => ActionKind::SetEnv,
        "setrsc" => ActionKind::SetRsc,
        "setsid" => ActionKind::SetSid,
        "setuid" => ActionKind::SetUid,
        "tag" => ActionKind::Tag,
        _ => return None,
    })
}

/// `initcol:collection=key`.
pub(crate) fn initcol<'a>(collection: &str, key: MacroString<'a>) -> Result<ActionKind<'a>, String> {
    match Collection::from_name(collection) {
        // SESSION and USER are initialised by `setsid` and `setuid`.
        Some(Collection::Persistent(collection @ (Persistent::Ip | Persistent::Global | Persistent::Resource))) => {
            Ok(ActionKind::InitCol { collection, key })
        }
        _ => Err("Something wrong with initcol: collection must be `ip', `global' or `resource'".to_string()),
    }
}

/// `setvar:collection.key`, with what it does to the variable.
pub(crate) fn setvar<'a>(
    collection: &str,
    key: MacroString<'a>,
    change: VariableChange<'a>,
) -> Result<ActionKind<'a>, String> {
    match Collection::from_name(collection) {
        Some(collection) => Ok(ActionKind::SetVar { collection, key, change }),
        None => Err(format!("Expecting a variable, got: {collection}")),
    }
}

/// The action `name` with `value`; `whole` is the two of them.
fn read(name: &str, value: Value<'_>, whole: &str) -> Result<ActionKind<'static>, String> {
    read_lowercase(&name.to_ascii_lowercase(), value, whole).map_err(|refused| match refused {
        Refused::Unexpected => format!("Expecting an action, got: {whole}"),
        Refused::Message(message) => message,
    })
}

/// [`read`], for a `name` in lower case.
fn read_lowercase(name: &str, value: Value<'_>, whole: &str) -> Result<ActionKind<'static>, Refused> {
    use ActionKind::*;
    let not_a_number = |name: &str, text: &str| format!("{name}: The input \"{text}\" is not a number.");
    Ok(match name {
        "accuracy" => {
            let text = value.text()?;
            Accuracy(values::number(text).ok_or_else(|| not_a_number("Accuracy", text))?)
        }
        "allow" if value.text.is_none() => Allow(values::Allow::FromNowOn),
        "allow" => match value.word()?.to_ascii_lowercase().as_str() {
            "phase" => Allow(values::Allow::Phase),
            "request" => Allow(values::Allow::Request),
            _ => return Err("Allow: if specified, the parameter must be: phase, request".to_string().into()),
        },
        "append" => value.unsupported("Append")?,
        "auditlog" => value.without_value(AuditLog)?,
        "block" => value.without_value(Block)?,
        "capture" => value.without_value(Capture)?,
        "chain" => value.without_value(Chain)?,
        "challenge" if value.text.is_none() => Challenge(None),
        "challenge" => {
            let name = value.word()?;
            Challenge(Some(
                Level::from_name(name).ok_or_else(|| {
                    format!("Challenge: if specified, the level must be: pow, interactive (not {name})")
                })?,
            ))
        }
        "ctl" => Ctl(ctl(value.text.unwrap_or(""))?),
        "deny" => value.without_value(Deny)?,
        "deprecatevar" => value.unsupported("DeprecateVar")?,
        "drop" => value.without_value(Drop)?,
        "exec" => Exec(value.quoted().or_else(|_| value.word())?.to_string()),
        "id" => {
            let text = value.text()?;
            Id(id(text).ok_or_else(|| format!("The input \"{text}\" does not seems to be a valid rule id."))?)
        }
        "log" => value.without_value(Log)?,
        "maturity" => {
            let text = value.text()?;
            Maturity(values::number(text).ok_or_else(|| not_a_number("Maturity", text))?)
        }
        "multimatch" => value.without_value(MultiMatch)?,
        "noauditlog" => value.without_value(NoAuditLog)?,
        "nolog" => value.without_value(NoLog)?,
        "pass" => value.without_value(Pass)?,
        "pause" => value.unsupported("Pause")?,
        "phase" => {
            let text = value.text()?;
            Phase(values::Phase::from_name(text).ok_or_else(|| format!("Unknown phase: {text}"))?)
        }
        "prepend" => value.unsupported("Prepend")?,
        "proxy" => value.unsupported("Proxy")?,
        "rev" => match value.text()? {
            // What a SecLang action list cannot hold.
            rev if value.written && rev.contains([',', '\'']) => return Err(Refused::Unexpected),
            rev => Rev(rev.to_string()),
        },
        "sanitisearg" | "sanitizearg" => SanitizeArg(value.text()?.to_string()),
        "sanitisematched" | "sanitizematched" => value.without_value(SanitizeMatched)?,
        "sanitisematchedbytes" | "sanitizematchedbytes" => match value.unquoted() {
            None => SanitizeMatchedBytes { keep_start: 0, keep_end: 0 },
            Some(kept) => {
                let (start, end) = kept.split_once('/').ok_or(Refused::Unexpected)?;
                SanitizeMatchedBytes {
                    keep_start: values::number(start).ok_or(Refused::Unexpected)?,
                    keep_end: values::number(end).ok_or(Refused::Unexpected)?,
                }
            }
        },
        "sanitiserequestheader" | "sanitizerequestheader" => SanitizeRequestHeader(value.text()?.to_string()),
        "sanitiseresponseheader" | "sanitizeresponseheader" => SanitizeResponseHeader(value.text()?.to_string()),
        "severity" => {
            let text = value.text()?;
            Severity(severity(text).ok_or_else(|| not_a_number("Severity", &text.to_ascii_lowercase()))?)
        }
        "skip" => {
            let text = value.digits()?;
            Skip(values::number(text).ok_or_else(|| not_a_number("Skip", text))?)
        }
        "skipafter" => SkipAfter(value.word()?.to_string()),
        "status" => {
            let text = value.digits()?;
            Status(values::number(text).ok_or_else(|| format!("Not a valid number: {text}"))?)
        }
        "t" => {
            let transformation = value.text.ok_or(Refused::Unexpected)?;
            match transformation.split_at_checked(4) {
                Some((lua, script)) if lua.eq_ignore_ascii_case("lua:") => {
                    LuaTransformation(script.to_string(), whole.to_string())
                }
                _ => Transformation(
                    TransformationName::from_name(transformation).ok_or(Refused::Unexpected)?,
                    whole.to_string(),
                ),
            }
        }
        "ver" => Ver(value.quoted()?.to_string()),
        "xmlns" => xmlns(value.word()?)?,
        _ => return Err(Refused::Unexpected),
    })
}

/// `xmlns:prefix=uri`, the URI in quotes or not.
fn xmlns(value: &str) -> Result<ActionKind<'static>, String> {
    let Some((prefix, uri)) = value.split_once('=') else {
        return Err("XMLS: Bad format, missing equals sign.".to_string());
    };
    if uri.is_empty() || prefix.is_empty() {
        return Err("XMLS: XMLNS is invalid. Expecting a name=value format.".to_string());
    }
    let uri = uri.strip_prefix('\'').and_then(|uri| uri.strip_suffix('\'')).unwrap_or(uri);
    if !has_scheme(uri) {
        return Err(format!("XMLS: Missing xmlns href for prefix: `{uri}'."));
    }
    Ok(ActionKind::XmlNs { prefix: prefix.to_string(), uri: uri.to_string() })
}

/// Whether `uri` is written as a URI: a scheme (RFC 3986: a letter, then
/// letters, digits, `+`, `-` or `.`), a `:` and something after it, as
/// `http://example.com/ns`, `https://example.com/ns` or `urn:example:ns`.
/// A namespace name is any URI; what has no scheme (`example.com/ns`) is
/// refused, as the regression test `action-xmlns.json` expects.
fn has_scheme(uri: &str) -> bool {
    let Some((scheme, rest)) = uri.split_once(':') else {
        return false;
    };
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        && !rest.is_empty()
}

/// What `ctl:option` changes; `option` is `name=value`.
fn ctl(option: &str) -> Result<Ctl, Refused> {
    let (name, value) = option.split_once('=').ok_or(Refused::Unexpected)?;
    let change = match name.to_ascii_lowercase().as_str() {
        "auditengine" => AuditEngine::from_name(value).map(Ctl::AuditEngine),
        "auditlogparts" => audit_log_parts(value),
        "forcerequestbodyvariable" => on_off(value).map(|_| Ctl::ForceRequestBodyVariable),
        "parsexmlintoargs" => XmlIntoArgs::from_name(value).map(Ctl::ParseXmlIntoArgs),
        "requestbodyaccess" => on_off(value).map(Ctl::RequestBodyAccess),
        "requestbodyprocessor" => BodyProcessor::from_name(value).map(Ctl::RequestBodyProcessor),
        "ruleengine" => RuleEngine::from_name(value).map(Ctl::RuleEngine),
        _ if value.is_empty() || !value.bytes().all(is_removed) => None,
        "ruleremovebyid" => Some(Ctl::RemoveById(ids(value)?)),
        "ruleremovebytag" => Some(Ctl::RemoveByTag(value.to_string())),
        // `;` separates ids, as in the ModSecurity fork that has this
        // action; ranges as in `ruleRemoveById`.
        "removescorebyid" => Some(Ctl::RemoveScoreById(ids(&value.replace(';', " "))?)),
        "ruleremovetargetbyid" => {
            let (rule, target) = rule_and_target(value, "ID")?;
            let rule = id(rule).ok_or_else(|| format!("Not able to convert '{rule}' into a number"))?;
            Some(Ctl::RemoveTargetById(rule, target))
        }
        "ruleremovetargetbytag" => {
            let (tag, target) = rule_and_target(value, "TAG")?;
            Some(Ctl::RemoveTargetByTag(tag.to_string(), target))
        }
        _ => None,
    };
    change.ok_or(Refused::Unexpected)
}

/// `+E` or `-FH`: which parts, and whether they are added. (`|` removes
/// too, as it does in C++.)
fn audit_log_parts(value: &str) -> Option<Ctl> {
    let (sign, letters) = value.split_at_checked(1)?;
    let change = match sign {
        "+" => PartsChange::Add,
        "-" | "|" => PartsChange::Remove,
        _ => return None,
    };
    let parts = !letters.is_empty() && letters.bytes().all(Parts::is_letter);
    parts.then(|| Ctl::AuditLogParts(change, Parts::from_letters(letters)))
}

/// Whether `c` may be in what a `ctl:ruleRemove*` or `ctl:removeScoreById`
/// removes.
fn is_removed(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_-.*/:;$@=()[]'".contains(&c)
}

/// The `rule;target` of a `ruleRemoveTarget*` (`what` is `ID` or `TAG`, for
/// the error); anything after a second `;` is ignored.
fn rule_and_target<'a>(value: &'a str, what: &str) -> Result<(&'a str, String), String> {
    let (rule, targets) = value.split_once(';').unwrap_or((value, ""));
    match targets.split(';').next() {
        Some(target) if !target.is_empty() => Ok((rule, target_name(target))),
        _ => Err(format!("{value} is not a valid '{what};VARIABLE'")),
    }
}

/// The variable a `ctl:ruleRemoveTarget*` action names, as a rule's
/// targets read it: under the name its values have (`STATUS_LINE` is
/// `STATUS`), and a key in single quotes is inside them (`ARGS:'a'` is
/// `ARGS:a`).
fn target_name(target: &str) -> String {
    let (variable, key) = target.split_at(target.find([':', '.']).unwrap_or(target.len()));
    let variable = VariableName::from_name(variable).map_or(variable, |v| v.name());
    let Some(separator) = key.chars().next() else { return variable.to_string() };
    let key = &key[1..];
    let key = key.strip_prefix('\'').and_then(|k| k.strip_suffix('\'')).filter(|k| !k.is_empty()).unwrap_or(key);
    format!("{variable}{separator}{key}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The action written `text`, shown; or the message of the error.
    fn action(text: &str) -> Result<String, String> {
        let name = text.split(':').next().unwrap();
        from_seclang(name, text).map(|kind| format!("{kind:?}"))
    }

    fn ok(text: &str) -> Result<String, String> {
        Ok(text.to_string())
    }

    fn error(text: &str) -> String {
        action(text).unwrap_err()
    }

    /// Each action says how its value is written, and what it may be.
    #[test]
    fn values_an_action_takes() {
        let unexpected = |text: &str| assert_eq!(error(text), format!("Expecting an action, got: {text}"));
        assert_eq!(action("deny"), ok("Deny"));
        assert_eq!(action("DENY"), ok("Deny"));
        unexpected("deny:1");
        unexpected("nosuch");
        assert_eq!(action("skipafter:END"), ok("SkipAfter(\"END\")"));
        assert_eq!(action("sanitiseArg:p"), ok("SanitizeArg(\"p\")"));
        assert_eq!(action("status:403"), ok("Status(403)"));
        unexpected("status:'403'");
        assert_eq!(error("status:99999"), "Not a valid number: 99999");
        assert_eq!(action("id:'7'"), ok("Id(7)"));
        assert_eq!(error("id:abc"), "The input \"abc\" does not seems to be a valid rule id.");
        assert_eq!(action("allow"), ok("Allow(FromNowOn)"));
        assert_eq!(action("allow:Phase"), ok("Allow(Phase)"));
        assert_eq!(action("allow:REQUEST"), ok("Allow(Request)"));
        unexpected("allow:");
        assert_eq!(error("allow:foo"), "Allow: if specified, the parameter must be: phase, request");
        assert_eq!(action("challenge:pow"), ok("Challenge(Some(ProofOfWork))"));
        assert_eq!(error("challenge:x"), "Challenge: if specified, the level must be: pow, interactive (not x)");
        unexpected("exec:");
        assert_eq!(action("sanitizeMatchedBytes:'1/2'"), ok("SanitizeMatchedBytes { keep_start: 1, keep_end: 2 }"));
        unexpected("sanitizeMatchedBytes:1");
        assert_eq!(error("phase:foo"), "Unknown phase: foo");
        assert_eq!(error("severity:'Foo'"), "Severity: The input \"foo\" is not a number.");
        assert_eq!(action("accuracy:8"), ok("Accuracy(8)"));
        // A quote that is not closed is part of the value.
        assert_eq!(error("accuracy:'5"), "Accuracy: The input \"'5\" is not a number.");
        assert_eq!(error("maturity:x"), "Maturity: The input \"x\" is not a number.");
        assert_eq!(action("skip:2"), ok("Skip(2)"));
        unexpected("skip:a");
        assert_eq!(action("ver:'CRS/3'"), ok("Ver(\"CRS/3\")"));
        unexpected("ver:1");
        assert_eq!(action("rev:'2.1'"), ok("Rev(\"2.1\")"));
        unexpected("rev:'a,b'");
        assert_eq!(action("t:lowerCase"), ok("Transformation(LowerCase, \"t:lowerCase\")"));
        assert_eq!(action("t:LUA:a.lua"), ok("LuaTransformation(\"a.lua\", \"t:LUA:a.lua\")"));
        unexpected("t:nosuch");
        assert_eq!(error("pause"), "Action: Pause is not yet supported.");
        unexpected("pause:1");
    }

    /// The value as it is, without the quotes of SecLang.
    #[test]
    fn values_that_are_not_written_in_seclang() {
        let action = |name, value| from_value(name, value).map(|kind| format!("{kind:?}"));
        assert_eq!(action("deny", None), ok("Deny"));
        assert_eq!(action("ver", Some("OWASP_CRS/4.8")), ok("Ver(\"OWASP_CRS/4.8\")"));
        assert_eq!(action("rev", Some("'a', b")), ok("Rev(\"'a', b\")"));
        assert_eq!(action("status", Some("403")), ok("Status(403)"));
        assert_eq!(action("deny", Some("1")), Err("Expecting an action, got: deny:1".to_string()));
    }

    #[test]
    fn collections() {
        for (name, collection) in [("ip", Persistent::Ip), ("IP", Persistent::Ip), ("Global", Persistent::Global)] {
            match initcol(name, Vec::new()) {
                Ok(ActionKind::InitCol { collection: named, .. }) => assert_eq!(named, collection),
                other => panic!("{name}: {other:?}"),
            }
        }
        for name in ["session", "USER", "tx"] {
            assert!(initcol(name, Vec::new()).unwrap_err().contains("collection must be"), "{name}");
        }
        assert!(matches!(
            setvar("Tx", Vec::new(), VariableChange::One),
            Ok(ActionKind::SetVar { collection: Collection::Tx, .. })
        ));
        assert_eq!(setvar("args", Vec::new(), VariableChange::One).unwrap_err(), "Expecting a variable, got: args");
    }

    #[test]
    fn namespaces() {
        let ns = |uri: &str| ok(&format!("XmlNs {{ prefix: \"a\", uri: {uri:?} }}"));
        assert_eq!(action("xmlns:a=http://x"), ns("http://x"));
        assert_eq!(action("xmlns:a='http://x'"), ns("http://x"));
        // A namespace name is any URI, not only an `http://` one.
        assert_eq!(action("xmlns:a=https://x"), ns("https://x"));
        assert_eq!(action("xmlns:a='urn:example:ns'"), ns("urn:example:ns"));
        assert_eq!(action("xmlns:a=DAV:x"), ns("DAV:x"));
        assert_eq!(error("xmlns:a"), "XMLS: Bad format, missing equals sign.");
        assert_eq!(error("xmlns:=http://x"), "XMLS: XMLNS is invalid. Expecting a name=value format.");
        assert_eq!(error("xmlns:a="), "XMLS: XMLNS is invalid. Expecting a name=value format.");
        // Not a URI: no scheme, an empty one, or nothing after it; or a
        // quote that is not closed.
        for uri in ["example.com/ns", ":x", "urn:", "1a:x", "a b:x", "/a:b", "'http://x"] {
            assert_eq!(error(&format!("xmlns:a={uri}")), format!("XMLS: Missing xmlns href for prefix: `{uri}'."));
        }
    }

    fn change(option: &str) -> Ctl {
        match from_seclang("ctl", &format!("ctl:{option}")) {
            Ok(ActionKind::Ctl(change)) => change,
            other => panic!("{option}: {other:?}"),
        }
    }

    #[test]
    fn ctl_settings() {
        assert_eq!(change("ruleEngine=DetectionOnly"), Ctl::RuleEngine(RuleEngine::DetectionOnly));
        assert_eq!(change("AUDITENGINE=relevantonly"), Ctl::AuditEngine(AuditEngine::RelevantOnly));
        assert_eq!(change("auditLogParts=+E"), Ctl::AuditLogParts(PartsChange::Add, Parts::E));
        assert_eq!(change("auditLogParts=-HK"), Ctl::AuditLogParts(PartsChange::Remove, Parts::H | Parts::K));
        assert_eq!(change("requestBodyAccess=Off"), Ctl::RequestBodyAccess(false));
        assert_eq!(change("requestBodyProcessor=XML"), Ctl::RequestBodyProcessor(BodyProcessor::Xml));
        assert_eq!(change("forceRequestBodyVariable=On"), Ctl::ForceRequestBodyVariable);
        for option in [
            "ruleEngine=Maybe",
            "ruleEngine",
            "auditLogParts=+",
            "auditLogParts=E",
            "auditLogParts=+e",
            "auditLogParts=\u{e9}",
            "requestBodyAccess=",
            "noSuch=On",
        ] {
            assert_eq!(error(&format!("ctl:{option}")), format!("Expecting an action, got: ctl:{option}"));
        }
    }

    #[test]
    fn ctl_removals() {
        assert_eq!(change("ruleRemoveById=10-20"), Ctl::RemoveById(std::iter::once(10..=20).collect()));
        assert_eq!(change("removeScoreById=1;3-4"), Ctl::RemoveScoreById(vec![1..=1, 3..=4]));
        assert_eq!(change("ruleRemoveByTag=attack-sqli"), Ctl::RemoveByTag("attack-sqli".into()));
        assert_eq!(change("ruleRemoveTargetById=1;ARGS:a"), Ctl::RemoveTargetById(1, "ARGS:a".into()));
        assert_eq!(change("ruleRemoveTargetByTag=t;ARGS:a;b"), Ctl::RemoveTargetByTag("t".into(), "ARGS:a".into()));
        let error = |option: &str| error(&format!("ctl:{option}"));
        assert_eq!(error("ruleRemoveById=a"), "Not a number or range: a");
        assert_eq!(error("ruleRemoveById=5-2"), "Invalid range: 5-2");
        assert_eq!(error("ruleRemoveTargetById=1"), "1 is not a valid 'ID;VARIABLE'");
        assert_eq!(error("ruleRemoveTargetById=a;ARGS"), "Not able to convert 'a' into a number");
        assert_eq!(error("ruleRemoveTargetByTag=t"), "t is not a valid 'TAG;VARIABLE'");
    }

    /// A target is named as a rule's targets name it: through an alias, or
    /// under the name its values have.
    #[test]
    fn a_target_is_named_as_rules_name_it() {
        assert_eq!(target_name("ARGS:'a'"), "ARGS:a");
        assert_eq!(target_name("args:b"), "ARGS:b");
        assert_eq!(target_name("TX.score"), "TX.score");
        assert_eq!(target_name("STATUS_LINE"), target_name("STATUS"));
        assert_eq!(target_name("MULTIPART_SEMICOLON_MISSING"), target_name("MULTIPART_MISSING_SEMICOLON"));
        assert_eq!(target_name("UNIQUE_ID"), target_name("unique_id"));
        assert_eq!(target_name("NOT_A_VARIABLE:x"), "NOT_A_VARIABLE:x");
    }
}
