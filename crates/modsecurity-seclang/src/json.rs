//! Configurations written in JSON, for the programs that write them
//! (`docs/json-configuration.md`).
//!
//! The document is a list of directives, each with the parts its SecLang
//! directive has, by the names SecLang gives them: a `SecRule` has its
//! variables, its operator and its actions, a setting has its value. What
//! differs is how a text is written: a JSON string is the text itself.
//! Nothing in it is read as a quote, an escape or a macro, so every text
//! can be written, and JSON's own escaping is done by the library that
//! writes the file. A macro is a variable of its own, in a list with the
//! texts around it.
//!
//! ```json
//! {"directives": [
//!     {"directive": "SecRuleEngine", "value": "On"},
//!     {"directive": "SecRule",
//!      "variables": [{"name": "RESPONSE_BODY"}],
//!      "operator": {"name": "contains", "value": "this is a \"quote\""},
//!      "actions": [{"name": "id", "value": 1001}, {"name": "phase", "value": 4}, {"name": "deny"}]}
//! ]}
//! ```
//!
//! [`directives`] gives the statements its SecLang would be.

use std::borrow::Cow;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use crate::action;
use crate::jwt::TokenSource;
use crate::operator;
use crate::setting::{self, Form};
use crate::{
    Action, ActionKind, Directive, JwtCheck, MacroString, Modifier, Operator, Piece, Position, Rules, Selector, Source,
    Span, Statement, SyntaxError, Target, VarRef, VariableChange, VariableName, refused, rule_id,
};

// ---------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------

/// A configuration. Each directive is read on its own, so that it knows
/// where it is in the file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document<'a> {
    /// The schema of the document (`docs/json-configuration.schema.json`),
    /// which editors read.
    #[serde(rename = "$schema")]
    _schema: Option<String>,
    #[serde(borrow)]
    directives: Vec<&'a RawValue>,
}

/// A directive, and the rule that continues a rule (`chain`, which has no
/// `directive`). Which of the other parts a directive has is its own:
/// a `SecRule` has `variables`, an `operator`, `actions` and maybe a
/// `chain`, a setting has a `value`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    directive: Option<String>,
    value: Option<Text>,
    variables: Option<Vec<JsonVariable>>,
    operator: Option<JsonOperator>,
    actions: Option<Vec<JsonAction>>,
    chain: Option<Box<Entry>>,
    options: Option<JwtOptions>,
}

/// The options of a `SecJwt`, by their SecLang names. One that SecLang
/// takes several times has a list here.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JwtOptions {
    keys: String,
    #[serde(default)]
    issuer: Vec<String>,
    #[serde(default)]
    audience: Vec<String>,
    #[serde(default)]
    from: Vec<JsonVariable>,
    leeway: Option<u32>,
    exp: Option<String>,
}

/// A variable: `ARGS`, with `key` the argument `ARGS:key`, with `regex`
/// the arguments `ARGS:/regex/`. As a target of a rule, `exclude` is
/// `!ARGS:key` and `count` is `&ARGS`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonVariable {
    name: String,
    key: Option<String>,
    regex: Option<String>,
    #[serde(default)]
    exclude: bool,
    #[serde(default)]
    count: bool,
}

/// `@name value`, or `!@name value` when `negated`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonOperator {
    name: String,
    value: Option<Text>,
    #[serde(default)]
    negated: bool,
}

/// An action by its SecLang name, `name:value`. `setvar` is
/// `collection.key`, changed as `op` says with `value`, and `initcol` is
/// `collection=value`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonAction {
    name: String,
    value: Option<Text>,
    collection: Option<String>,
    key: Option<Text>,
    op: Option<SetVarOp>,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum SetVarOp {
    Set,
    Add,
    Subtract,
    Unset,
}

/// A text: a string, or a list of strings and of the variables whose value
/// takes their place when the rule runs (SecLang's `%{VAR}`). A whole
/// number is the text of its digits (`"value": 403`).
struct Text(Vec<Part>);

enum Part {
    Text(String),
    Variable(JsonVariable),
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;

        impl<'de> Visitor<'de> for TextVisitor {
            type Value = Text;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string, a whole number, or a list of strings and variables")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Text, E> {
                Ok(Text(vec![Part::Text(text.to_string())]))
            }

            fn visit_u64<E: de::Error>(self, number: u64) -> Result<Text, E> {
                Ok(Text(vec![Part::Text(number.to_string())]))
            }

            fn visit_i64<E: de::Error>(self, number: i64) -> Result<Text, E> {
                Ok(Text(vec![Part::Text(number.to_string())]))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Text, A::Error> {
                let mut parts = Vec::new();
                while let Some(part) = list.next_element()? {
                    parts.push(part);
                }
                Ok(Text(parts))
            }
        }

        deserializer.deserialize_any(TextVisitor)
    }
}

impl<'de> Deserialize<'de> for Part {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PartVisitor;

        impl<'de> Visitor<'de> for PartVisitor {
            type Value = Part;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string or a variable")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Part, E> {
                Ok(Part::Text(text.to_string()))
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Part, A::Error> {
                JsonVariable::deserialize(de::value::MapAccessDeserializer::new(map)).map(Part::Variable)
            }
        }

        deserializer.deserialize_any(PartVisitor)
    }
}

/// Reads the directives of the JSON document `source`, in order, each when
/// it is asked for: the statements of each, which are several for a
/// `SecRule` that others continue (its `chain`). The first error is the
/// last thing to read.
pub fn directives<'s>(
    source: &'s Source<'_>,
) -> impl Iterator<Item = Result<Vec<Statement<'static>>, SyntaxError>> + 's {
    let (directives, error) = match document(source) {
        Ok(document) => (document.directives, None),
        Err(error) => (Vec::new(), Some(Err(error))),
    };
    let directives = directives.into_iter().enumerate();
    error.into_iter().chain(directives.map(move |(index, json)| directive(source, index, json.get())))
}

fn document<'a>(source: &Source<'a>) -> Result<Document<'a>, SyntaxError> {
    let text = std::str::from_utf8(source.bytes())
        .map_err(|_| refused(Span { start: 0, end: 0 }, "The JSON configuration is not UTF-8.".to_string()))?;
    serde_json::from_str(text).map_err(|error| invalid(source, 0, &error))
}

/// The directive `index` of the document: `json` is a piece of it.
fn directive(source: &Source<'_>, index: usize, json: &str) -> Result<Vec<Statement<'static>>, SyntaxError> {
    let start = json.as_ptr() as usize - source.bytes().as_ptr() as usize;
    let entry: Entry = serde_json::from_str(json).map_err(|error| invalid(source, start, &error))?;
    let span = Span { start, end: start + json.len() };
    let place = format!("directives[{index}]: ");
    statements(entry, span, &place).map_err(|error| refused(span, format!("{place}{error}")))
}

/// The error of JSON in the piece of the document that starts at `start`.
fn invalid(source: &Source<'_>, start: usize, error: &serde_json::Error) -> SyntaxError {
    // Its position is in the piece: a line and a column from 1.
    let first = source.position(start);
    let column = error.column().max(1);
    let at = source.offset(match error.line() {
        1 => Position { line: first.line, column: first.column + column - 1 },
        line => Position { line: first.line + line - 1, column },
    });
    let text = error.to_string();
    let end = text.rfind(" at line ").unwrap_or(text.len());
    refused(Span { start: at, end: at }, format!("Invalid JSON configuration: {}.", &text[..end]))
}

// ---------------------------------------------------------------------------
// The directives
// ---------------------------------------------------------------------------

/// What reading a part of a directive gives, or what is wrong with it: the
/// message, which says where in the directive.
type Read<T> = Result<T, String>;

/// `result`, with the place of its error in the directive.
fn within<T>(place: impl std::fmt::Display, result: Read<T>) -> Read<T> {
    result.map_err(|error| format!("{place}: {error}"))
}

impl Entry {
    /// Refuses the parts that the directive `name` does not have: every
    /// part but those of `has`.
    fn only(&self, name: &str, has: &[&str]) -> Read<()> {
        let given = [
            ("value", self.value.is_some()),
            ("variables", self.variables.is_some()),
            ("operator", self.operator.is_some()),
            ("actions", self.actions.is_some()),
            ("chain", self.chain.is_some()),
            ("options", self.options.is_some()),
        ];
        match given.iter().find(|(part, given)| *given && !has.contains(part)) {
            Some((part, _)) => Err(format!("{name} has no `{part}`")),
            None => Ok(()),
        }
    }
}

/// The part `part` of the directive `name`, which needs it.
fn needed<T>(name: &str, part: &str, value: Option<T>) -> Read<T> {
    value.ok_or_else(|| format!("{name} needs `{part}`"))
}

/// The statements of a directive at `span`, which `place` names.
fn statements(mut entry: Entry, span: Span, place: &str) -> Read<Vec<Statement<'static>>> {
    let name = entry.directive.take().ok_or("a directive needs its name, `directive`")?;
    let lower = name.to_ascii_lowercase();
    if lower == "secrule" {
        return chain(entry, span, place);
    }
    let directive = match lower.as_str() {
        "secaction" | "secdefaultaction" => {
            entry.only(&name, &["actions"])?;
            let actions = actions(needed(&name, "actions", entry.actions)?, span)?;
            if lower == "secaction" {
                Directive::Action(actions)
            } else {
                Directive::default_action(actions).map_err(|(_, message)| message)?
            }
        }
        "secrulescript" => {
            entry.only(&name, &["value", "actions"])?;
            let path = needed(&name, "value", plain(entry.value)?)?;
            Directive::Script { path, actions: actions(needed(&name, "actions", entry.actions)?, span)? }
        }
        "secruleupdatetargetbyid" | "secruleupdatetargetbytag" | "secruleupdatetargetbymsg" => {
            entry.only(&name, &["value", "variables"])?;
            let selector = needed(&name, "value", plain(entry.value)?)?;
            let variables = targets(needed(&name, "variables", entry.variables)?, span)?;
            let rules = match &lower["secruleupdatetargetby".len()..] {
                "id" => Rules::Id(rule_id("SecRuleUpdateTargetById", &selector)?),
                "tag" => Rules::Tag(selector),
                _ => Rules::Msg(selector),
            };
            Directive::UpdateTarget { rules, variables }
        }
        "secruleupdateactionbyid" => {
            entry.only(&name, &["value", "actions"])?;
            let id = needed(&name, "value", plain(entry.value)?)?;
            let actions = actions(needed(&name, "actions", entry.actions)?, span)?;
            Directive::update_action(rule_id("SecRuleUpdateActionById", &id)?, actions)
                .map_err(|(_, message)| message)?
        }
        "secjwt" => {
            entry.only(&name, &["value", "options"])?;
            let check = needed(&name, "value", plain(entry.value)?)?;
            Directive::Jwt(jwt(&check, needed(&name, "options", entry.options)?, span)?)
        }
        _ => {
            entry.only(&name, &["value"])?;
            let value = plain(entry.value)?;
            let (setting, form) = setting::find(&name).ok_or_else(|| format!("Unknown directive: {name}"))?;
            Directive::Setting { setting, value: setting_value(&name, form, value)? }
        }
    };
    Ok(vec![Statement { directive, span, place: place.to_string() }])
}

/// The check of a `SecJwt` at `span`, named `name`.
fn jwt(name: &str, options: JwtOptions, span: Span) -> Read<JwtCheck> {
    let mut check = JwtCheck::named(name)?;
    check.set("keys", &options.keys)?;
    for issuer in &options.issuer {
        check.set("issuer", issuer)?;
    }
    for audience in &options.audience {
        check.set("audience", audience)?;
    }
    for variable in options.from {
        if variable.exclude || variable.count {
            return Err("a token is not read from an excluded or counted variable".to_string());
        }
        let VarRef { name, selector, .. } = var(variable, span)?;
        check.from.push(TokenSource::new(name, selector)?);
    }
    if let Some(leeway) = options.leeway {
        check.leeway = Some(leeway);
    }
    if let Some(exp) = &options.exp {
        check.set("exp", exp)?;
    }
    check.complete()
}

/// The value of the setting `name`, of the form `form`: one of its words,
/// or its text as it is.
fn setting_value(name: &str, form: Form, value: Option<String>) -> Read<String> {
    match (form, value) {
        (Form::Words([]), None) => Ok(String::new()),
        (Form::Words([]), Some(_)) => Err(format!("{name} has no `value`")),
        (_, None) => Err(format!("{name} needs `value`")),
        (Form::Words(words), Some(value)) => match words.iter().find(|w| w.eq_ignore_ascii_case(&value)) {
            Some(word) => Ok(word.to_string()),
            None => Err(format!("Invalid value for {name}: {value}")),
        },
        // As SecLang refuses `""`.
        (Form::Value(_), Some(value)) if value.is_empty() => Err(format!("Invalid value for {name}: \"\"")),
        (Form::Value(_), Some(value)) => Ok(value),
    }
}

/// A `SecRule` and the rules that continue it, the one `chain` of the
/// other. A rule that is continued has the `chain` action of SecLang.
fn chain(first: Entry, span: Span, place: &str) -> Read<Vec<Statement<'static>>> {
    let mut rules = Vec::new();
    let mut next = Some(Box::new(first));
    while let Some(rule) = next {
        // `chain: chain: ` for the third rule.
        let link = "chain: ".repeat(rules.len());
        let name = if rules.is_empty() { "SecRule" } else { "a rule of a chain" };
        let read = || {
            if rule.directive.is_some() {
                return Err("a rule of a chain has no `directive`".to_string());
            }
            rule.only(name, &["variables", "operator", "actions", "chain"])?;
            let variables = targets(needed(name, "variables", rule.variables)?, span)?;
            let operator = within("operator", operator(needed(name, "operator", rule.operator)?, span))?;
            let mut actions = actions(rule.actions.unwrap_or_default(), span)?;
            if rule.chain.is_some() {
                actions.push(Action { kind: ActionKind::Chain, span });
            }
            Ok((Directive::Rule { variables, operator, actions }, rule.chain))
        };
        let (directive, chain) = read().map_err(|error| format!("{link}{error}"))?;
        rules.push(Statement { directive, span, place: format!("{place}{link}") });
        next = chain;
    }
    Ok(rules)
}

// ---------------------------------------------------------------------------
// The parts of a directive
// ---------------------------------------------------------------------------

/// The targets of a rule, or of an update of the targets of rules.
fn targets(variables: Vec<JsonVariable>, span: Span) -> Read<Vec<Target>> {
    let target = |(index, v): (usize, JsonVariable)| {
        let modifier = match (v.exclude, v.count) {
            (true, true) => Err("a variable is excluded or counted, not both".to_string()),
            (true, false) => Ok(Some(Modifier::Exclusion)),
            (false, true) => Ok(Some(Modifier::Count)),
            (false, false) => Ok(None),
        };
        let target = modifier.and_then(|modifier| Ok(Target { modifier, var: var(v, span)?, span }));
        within(format_args!("variables[{index}]"), target)
    };
    variables.into_iter().enumerate().map(target).collect()
}

fn var(variable: JsonVariable, span: Span) -> Read<VarRef> {
    let selector = match (variable.key, variable.regex) {
        (None, None) => Selector::All,
        (Some(key), None) => Selector::Key(key),
        (None, Some(regex)) => Selector::Regex(regex),
        (Some(_), Some(_)) => return Err("a variable has a key or a regex, not both".to_string()),
    };
    Ok(VarRef { name: VariableName::read(&variable.name, &selector)?, selector, span })
}

/// The string of `text`: its texts as they are, and its variables.
fn pieces(text: Option<Text>, span: Span) -> Read<MacroString<'static>> {
    let mut pieces = Vec::new();
    for part in text.map(|text| text.0).unwrap_or_default() {
        match part {
            Part::Text(text) if text.is_empty() => {}
            Part::Text(text) => pieces.push(Piece::Text(Cow::Owned(text.into_bytes()))),
            Part::Variable(v) if v.exclude || v.count => {
                return Err("a variable in a text is not excluded or counted".to_string());
            }
            Part::Variable(v) => pieces.push(Piece::Macro { var: var(v, span)?, span }),
        }
    }
    Ok(pieces)
}

/// `text` when it has no variable: a value that is not a string with
/// macros (of a setting, of an action that takes none).
fn plain(text: Option<Text>) -> Read<Option<String>> {
    let Some(Text(parts)) = text else { return Ok(None) };
    let mut value = String::new();
    for part in parts {
        match part {
            Part::Text(text) => value.push_str(&text),
            Part::Variable(_) => return Err("this value cannot hold a variable".to_string()),
        }
    }
    Ok(Some(value))
}

fn operator(operator: JsonOperator, span: Span) -> Read<Operator<'static>> {
    let (name, param) = operator::read(&operator.name, pieces(operator.value, span)?, false)?;
    Ok(Operator { negated: operator.negated, name, param, span })
}

/// The actions of a directive.
fn actions(list: Vec<JsonAction>, span: Span) -> Read<Vec<Action<'static>>> {
    let action = |(index, a)| {
        let kind = within(format_args!("actions[{index}]"), action(a, span))?;
        Ok(Action { kind, span })
    };
    list.into_iter().enumerate().map(action).collect()
}

fn action(given: JsonAction, span: Span) -> Read<ActionKind<'static>> {
    let name = given.name.to_ascii_lowercase();
    if name == "setvar" {
        return setvar(given, span);
    }
    // Only `setvar` has a key and an operation.
    if given.key.is_some() || given.op.is_some() {
        return Err(format!("the action {} has no `key` and no `op`", given.name));
    }
    if name == "initcol" {
        let collection = given.collection.ok_or("initcol needs a `collection`")?;
        return action::initcol(&collection, pieces(given.value, span)?);
    }
    if given.collection.is_some() {
        return Err(format!("the action {} has no `collection`", given.name));
    }
    if name == "chain" {
        return Err("the rule that continues a rule is its `chain`".to_string());
    }
    match action::with_macros(&name) {
        Some(new) => Ok(new(pieces(given.value, span)?)),
        None => action::from_value(&given.name, plain(given.value)?.as_deref()),
    }
}

fn setvar(given: JsonAction, span: Span) -> Read<ActionKind<'static>> {
    let collection = given.collection.ok_or("setvar needs a `collection`")?;
    let key = pieces(Some(given.key.ok_or("setvar needs a `key`")?), span)?;
    let change = match (given.op, given.value) {
        (None, None) => VariableChange::One,
        (Some(SetVarOp::Unset), None) => VariableChange::Unset,
        (Some(SetVarOp::Unset), Some(_)) => return Err("setvar with the `op` unset has no `value`".to_string()),
        (Some(_), None) => return Err("setvar with this `op` needs a `value`".to_string()),
        (op, value) => {
            let value = pieces(value, span)?;
            match op {
                Some(SetVarOp::Add) => VariableChange::Add(value),
                Some(SetVarOp::Subtract) => VariableChange::Subtract(value),
                _ => VariableChange::Set(value),
            }
        }
    };
    action::setvar(&collection, key, change)
}
