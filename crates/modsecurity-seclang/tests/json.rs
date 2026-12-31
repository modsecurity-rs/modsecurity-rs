//! A configuration written in JSON is the statements that its SecLang is.
//!
//! Every directive of the configurations in the repository (and of OWASP
//! CRS, with `CRS_DIR` set) is written in JSON from its statement, and read
//! again: the statement read is written the same. The schema of these
//! documents (`tests/json_schema.rs`) takes each.
//!
//! With `JSON_SEEDS` set to a directory, the documents are written there:
//! the seeds of the `json_config` fuzz target (`fuzz/README.md`).

mod common;

use common::{files, regression_configs, repo};
use modsecurity_seclang::values::{Allow, AuditEngine, Collection, PartsChange, Persistent, Phase};
use modsecurity_seclang::values::{RuleEngine, XmlIntoArgs};
use modsecurity_seclang::{
    ActionKind, Ctl, Directive, MacroString, Modifier, Operator, Piece, Rules, Selector, Source, Statement, Target,
    VarRef, VariableChange, json, statements,
};
use serde_json::{Map, Value, json};

fn variable(v: &VarRef, modifier: Option<Modifier>) -> Value {
    let mut o = json!({"name": v.name.name()});
    match &v.selector {
        Selector::All => {}
        Selector::Key(key) => o["key"] = key.as_str().into(),
        Selector::Regex(regex) => o["regex"] = regex.as_str().into(),
    }
    match modifier {
        Some(Modifier::Exclusion) => o["exclude"] = true.into(),
        Some(Modifier::Count) => o["count"] = true.into(),
        None => {}
    }
    o
}

/// A string with macros: a string when it is one text, a list otherwise.
/// `None` when it is not UTF-8, which JSON cannot hold.
fn text(pieces: &MacroString<'_>) -> Option<Value> {
    let mut parts = Vec::new();
    for piece in pieces {
        parts.push(match piece {
            Piece::Text(t) => Value::String(String::from_utf8(t.to_vec()).ok()?),
            Piece::Macro { var, .. } => variable(var, None),
        });
    }
    Some(match parts.as_slice() {
        [text @ Value::String(_)] => text.clone(),
        _ => Value::Array(parts),
    })
}

fn targets(list: &[Target]) -> Value {
    list.iter().map(|t| variable(&t.var, t.modifier)).collect()
}

fn operator(o: &Operator<'_>) -> Option<Value> {
    let mut json = json!({"name": o.name.name(), "negated": o.negated});
    if !o.param.is_empty() {
        json["value"] = text(&o.param)?;
    }
    Some(json)
}

fn action(kind: &ActionKind<'_>) -> Option<Value> {
    let plain = |name: &str| Some(json!({"name": name}));
    let with = |name: &str, value: Value| Some(json!({"name": name, "value": value}));
    let macros = |name: &str, value: &MacroString<'_>| Some(json!({"name": name, "value": text(value)?}));
    match kind {
        ActionKind::Id(id) => with("id", (*id).into()),
        ActionKind::Phase(phase) => {
            let number = match phase {
                Phase::Connection => 0,
                Phase::RequestHeaders => 1,
                Phase::RequestBody => 2,
                Phase::ResponseHeaders => 3,
                Phase::ResponseBody => 4,
                Phase::Logging => 5,
            };
            with("phase", number.into())
        }
        ActionKind::Rev(rev) => with("rev", rev.as_str().into()),
        ActionKind::Ver(ver) => with("ver", ver.as_str().into()),
        ActionKind::Accuracy(n) => with("accuracy", (*n).into()),
        ActionKind::Maturity(n) => with("maturity", (*n).into()),
        ActionKind::Chain => unreachable!("`chain` is not an action in JSON"),
        // (A rule may write it in any case; the schema has this one.)
        ActionKind::Transformation(transformation, _) => with("t", transformation.name().into()),
        ActionKind::LuaTransformation(script, _) => with("t", format!("lua:{script}").into()),
        ActionKind::Allow(Allow::FromNowOn) => plain("allow"),
        ActionKind::Allow(Allow::Phase) => with("allow", "phase".into()),
        ActionKind::Allow(Allow::Request) => with("allow", "request".into()),
        ActionKind::Block => plain("block"),
        ActionKind::Challenge(None) => plain("challenge"),
        ActionKind::Challenge(Some(level)) => with("challenge", level.name().into()),
        ActionKind::Deny => plain("deny"),
        ActionKind::Drop => plain("drop"),
        ActionKind::Pass => plain("pass"),
        ActionKind::Redirect(url) => macros("redirect", url),
        ActionKind::Status(status) => with("status", (*status).into()),
        ActionKind::AuditLog => plain("auditlog"),
        ActionKind::NoAuditLog => plain("noauditlog"),
        ActionKind::Log => plain("log"),
        ActionKind::NoLog => plain("nolog"),
        ActionKind::LogData(data) => macros("logdata", data),
        ActionKind::Msg(msg) => macros("msg", msg),
        ActionKind::Severity(severity) => with("severity", (*severity).into()),
        ActionKind::Tag(tag) => macros("tag", tag),
        ActionKind::SanitizeArg(name) => with("sanitizeArg", name.as_str().into()),
        ActionKind::SanitizeRequestHeader(name) => with("sanitizeRequestHeader", name.as_str().into()),
        ActionKind::SanitizeResponseHeader(name) => with("sanitizeResponseHeader", name.as_str().into()),
        ActionKind::SanitizeMatched => plain("sanitizeMatched"),
        ActionKind::SanitizeMatchedBytes { keep_start, keep_end } => {
            with("sanitizeMatchedBytes", format!("{keep_start}/{keep_end}").into())
        }
        ActionKind::Capture => plain("capture"),
        ActionKind::ExpireVar(expiry) => macros("expirevar", expiry),
        ActionKind::InitCol { collection, key } => {
            Some(json!({"name": "initcol", "collection": persistent(*collection), "value": text(key)?}))
        }
        ActionKind::SetEnv(assignment) => macros("setenv", assignment),
        ActionKind::SetRsc(key) => macros("setrsc", key),
        ActionKind::SetSid(key) => macros("setsid", key),
        ActionKind::SetUid(key) => macros("setuid", key),
        ActionKind::SetVar { collection, key, change } => {
            let collection = match collection {
                Collection::Tx => "tx",
                Collection::Persistent(collection) => persistent(*collection),
            };
            let mut json = json!({"name": "setvar", "collection": collection, "key": text(key)?});
            let (op, value) = match change {
                VariableChange::Set(value) => ("set", Some(value)),
                VariableChange::Add(value) => ("add", Some(value)),
                VariableChange::Subtract(value) => ("subtract", Some(value)),
                VariableChange::Unset => ("unset", None),
                VariableChange::One => return Some(json),
            };
            json["op"] = op.into();
            if let Some(value) = value {
                json["value"] = text(value)?;
            }
            Some(json)
        }
        ActionKind::Ctl(change) => with("ctl", ctl(change).into()),
        ActionKind::Exec(script) => with("exec", script.as_str().into()),
        ActionKind::MultiMatch => plain("multiMatch"),
        ActionKind::Skip(rules) => with("skip", (*rules).into()),
        ActionKind::SkipAfter(marker) => with("skipAfter", marker.as_str().into()),
        ActionKind::XmlNs { prefix, uri } => with("xmlns", format!("{prefix}={uri}").into()),
    }
}

fn persistent(collection: Persistent) -> &'static str {
    match collection {
        Persistent::Global => "global",
        Persistent::Ip => "ip",
        Persistent::Resource => "resource",
        Persistent::Session => "session",
        Persistent::User => "user",
    }
}

fn ctl(change: &Ctl) -> String {
    let on_off = |on: &bool| if *on { "On" } else { "Off" };
    let ids = |ids: &[std::ops::RangeInclusive<u64>], separator: &str| {
        ids.iter().map(|r| format!("{}-{}", r.start(), r.end())).collect::<Vec<_>>().join(separator)
    };
    let (name, value) = match change {
        Ctl::AuditEngine(engine) => {
            let word = match engine {
                AuditEngine::On => "On",
                AuditEngine::Off => "Off",
                AuditEngine::RelevantOnly => "RelevantOnly",
            };
            ("auditEngine", word.to_string())
        }
        Ctl::AuditLogParts(PartsChange::Add, parts) => ("auditLogParts", format!("+{}", parts.letters())),
        Ctl::AuditLogParts(PartsChange::Remove, parts) => ("auditLogParts", format!("-{}", parts.letters())),
        Ctl::ForceRequestBodyVariable => ("forceRequestBodyVariable", "On".to_string()),
        Ctl::ParseXmlIntoArgs(value) => {
            let word = match value {
                XmlIntoArgs::On => "On",
                XmlIntoArgs::Off => "Off",
                XmlIntoArgs::OnlyArgs => "OnlyArgs",
            };
            ("parseXmlIntoArgs", word.to_string())
        }
        Ctl::RemoveById(list) => ("ruleRemoveById", ids(list, ";")),
        Ctl::RemoveByTag(tag) => ("ruleRemoveByTag", tag.clone()),
        Ctl::RemoveScoreById(list) => ("removeScoreById", ids(list, ";")),
        Ctl::RemoveTargetById(id, target) => ("ruleRemoveTargetById", format!("{id};{target}")),
        Ctl::RemoveTargetByTag(tag, target) => ("ruleRemoveTargetByTag", format!("{tag};{target}")),
        Ctl::RequestBodyAccess(on) => ("requestBodyAccess", on_off(on).to_string()),
        Ctl::RequestBodyProcessor(processor) => ("requestBodyProcessor", processor.name().to_string()),
        Ctl::RuleEngine(engine) => {
            let word = match engine {
                RuleEngine::Enabled => "On",
                RuleEngine::Disabled => "Off",
                RuleEngine::DetectionOnly => "DetectionOnly",
            };
            ("ruleEngine", word.to_string())
        }
    };
    format!("{name}={value}")
}

fn has_chain(directive: &Directive<'_>) -> bool {
    let (Directive::Rule { actions, .. } | Directive::Script { actions, .. } | Directive::Action(actions)) = directive
    else {
        return false;
    };
    actions.iter().any(|a| matches!(a.kind, ActionKind::Chain))
}

/// The actions but `chain`.
fn actions(list: &[modsecurity_seclang::Action<'_>]) -> Option<Value> {
    list.iter().filter(|a| !matches!(a.kind, ActionKind::Chain)).map(|a| action(&a.kind)).collect()
}

/// The directive that starts with the first of `statements` in JSON, and
/// how many of them it is: a rule is one with the rules of its chain.
fn directive(statements: &[Statement<'_>]) -> Option<(Value, usize)> {
    let one = |name: &str, parts: Value| {
        let mut json = json!({"directive": name});
        json.as_object_mut().expect("an object").extend(parts.as_object().expect("an object").clone());
        Some((json, 1))
    };
    let first = &statements.first()?.directive;
    if has_chain(first) && !matches!(first, Directive::Rule { .. }) {
        return None;
    }
    match first {
        Directive::Rule { .. } => {
            let (mut rule, used) = chain(statements)?;
            rule.insert("directive".to_string(), "SecRule".into());
            Some((rule.into(), used))
        }
        Directive::Action(list) => one("SecAction", json!({"actions": actions(list)?})),
        Directive::DefaultAction(list) => one("SecDefaultAction", json!({"actions": actions(list)?})),
        Directive::Script { path, actions: list } => {
            one("SecRuleScript", json!({"value": path, "actions": actions(list)?}))
        }
        Directive::UpdateTarget { rules, variables } => {
            let (name, value) = match rules {
                Rules::Id(id) => ("SecRuleUpdateTargetById", Value::from(*id)),
                Rules::Tag(tag) => ("SecRuleUpdateTargetByTag", tag.as_str().into()),
                Rules::Msg(msg) => ("SecRuleUpdateTargetByMsg", msg.as_str().into()),
            };
            one(name, json!({"value": value, "variables": targets(variables)}))
        }
        Directive::UpdateAction { id, actions: list } => {
            one("SecRuleUpdateActionById", json!({"value": id, "actions": actions(list)?}))
        }
        // `tests/jwt.rs` compares the two forms.
        Directive::Jwt(_) => None,
        Directive::Setting { setting, value } if value.is_empty() => one(setting.name(), json!({})),
        Directive::Setting { setting, value } => one(setting.name(), json!({"value": value})),
    }
}

/// The rule that is the first of `statements`, with the ones that continue
/// it.
fn chain(statements: &[Statement<'_>]) -> Option<(Map<String, Value>, usize)> {
    let directive = &statements.first()?.directive;
    let Directive::Rule { variables, operator: op, actions: list } = directive else { return None };
    let mut rule = Map::new();
    rule.insert("variables".to_string(), targets(variables));
    rule.insert("operator".to_string(), operator(op)?);
    rule.insert("actions".to_string(), actions(list)?);
    if !has_chain(directive) {
        return Some((rule, 1));
    }
    let (next, used) = chain(&statements[1..])?;
    rule.insert("chain".to_string(), next.into());
    Some((rule, used + 1))
}

/// The configurations with a name.
fn configurations() -> Vec<(String, Vec<u8>)> {
    let mut paths = files(&repo().join("rules"), "conf");
    paths.push(repo().join("modsecurity.conf-recommended"));
    paths.extend(files(&repo().join("test/test-cases/data"), "conf"));
    if let Some(dir) = std::env::var_os("CRS_DIR").map(std::path::PathBuf::from) {
        paths.extend(files(&dir.join("rules"), "conf"));
        paths.push(dir.join("crs-setup.conf.example"));
    }
    let mut out: Vec<_> =
        paths.iter().map(|p| (p.display().to_string(), std::fs::read(p).expect("a configuration"))).collect();
    for file in files(&repo().join("test/test-cases/regression"), "json") {
        for (i, config) in regression_configs(&file).into_iter().enumerate() {
            out.push((format!("{}#{i}", file.display()), config));
        }
    }
    out
}

#[test]
fn json_is_what_seclang_is() {
    let seeds = std::env::var_os("JSON_SEEDS").map(std::path::PathBuf::from);
    let schema = std::fs::read(repo().join("docs/json-configuration.schema.json")).expect("the schema");
    let schema = serde_json::from_slice(&schema).expect("the schema");
    let schema = jsonschema::draft7::new(&schema).expect("the schema");
    let (mut compared, mut left) = (0, 0);
    for (n, (name, config)) in configurations().iter().enumerate() {
        let source = Source::new(config);
        // Those before an error, if any.
        let statements: Vec<_> = statements(&source).map_while(Result::ok).collect();
        let mut document = Vec::new();
        let mut i = 0;
        while i < statements.len() {
            // What JSON cannot hold: a chain that is not closed, and text
            // that is not UTF-8.
            let Some((json, used)) = directive(&statements[i..]) else {
                left += 1;
                i += 1;
                continue;
            };
            document.push(json);
            i += used;
        }
        let whole = json!({"directives": document});
        let errors: Vec<_> = schema.iter_errors(&whole).map(|e| format!("{}: {e}", e.instance_path())).collect();
        assert!(errors.is_empty(), "{name}: {errors:#?}");
        let text = whole.to_string();
        let source = Source::new(text.as_bytes());
        let mut read = json::directives(&source);
        for written in document {
            let statements = read.next().expect("a directive").unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(directive(&statements), Some((written, statements.len())), "{name}");
            compared += 1;
        }
        assert!(read.next().is_none());
        if let Some(dir) = &seeds {
            std::fs::write(dir.join(format!("{n}.json")), &text).expect("a seed written");
        }
    }
    println!("{compared} directives in JSON, {left} left");
    // The regression tests alone have more than three thousand.
    assert!(compared > 3000, "{compared} directives in JSON");
    assert!(left < 60, "{left} statements left in SecLang");
}
