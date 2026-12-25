//! Reads SecLang: the grammar (`seclang.pest`) finds the parts of each
//! statement, and the functions here make the statement of them. Which
//! names there are and which values they take is for the modules of the
//! actions, the operators, the settings and the variables to say.

use pest::Parser;
use pest::iterators::Pair;
use pest_derive::Parser;

use crate::source::Latin1;
use crate::{
    Action, ActionKind, Directive, JwtCheck, Modifier, Operator, OperatorName, Piece, Rules, Selector, Source, Span,
    Statement, SyntaxError, SyntaxErrorKind, Target, VarRef, VariableChange, VariableName, action, operator, refused,
    rule_id, setting,
};

#[derive(Parser)]
#[grammar = "seclang.pest"]
struct SecLang;

/// Reads the statements of a configuration, in order, each when it is
/// asked for (with the blank lines and comments before it); the first
/// error ends them. A reader that applies each statement before it asks
/// for the next applies those before an error, in order, and stops at the
/// first that fails (as ModSecurity does, when the error is after an
/// `Include` that fails, for instance).
pub fn statements<'s, 'a>(source: &'s Source<'a>) -> Statements<'s, 'a> {
    Statements { source, from: Some(0) }
}

/// The statements of a configuration ([`statements`]), and the error that
/// ends them.
pub struct Statements<'s, 'a> {
    source: &'s Source<'a>,
    /// Where the next statement starts in the text; `None` after the last
    /// one or an error.
    from: Option<usize>,
}

impl<'s> Iterator for Statements<'s, '_> {
    type Item = Result<Statement<'s>, SyntaxError>;

    fn next(&mut self) -> Option<Self::Item> {
        let (source, from) = (self.source, self.from.take()?);
        let pair = match SecLang::parse(Rule::statement, &source.text()[from..]) {
            Ok(mut pairs) => pairs.next().expect("a statement"),
            Err(e) => return Some(Err(syntax_error(source, from, &e))),
        };
        // A statement, or the end of the text.
        let (statement, end) = statement_from_pair(source, from, pair);
        if let Some(Ok(_)) = statement {
            assert!(end > from, "no progress at {from}");
            self.from = Some(end);
        }
        statement
    }
}

/// A statement from its pair, whose spans are relative to the offset
/// `base` of the text. The end it returns is an offset of the text.
fn statement_from_pair<'s>(
    source: &Source<'_>,
    base: usize,
    statement: Pair<'s, Rule>,
) -> (Option<Result<Statement<'s>, SyntaxError>>, usize) {
    let end = base + statement.as_span().end();
    let inner = statement.into_inner().find(|p| {
        matches!(
            p.as_rule(),
            Rule::sec_rule
                | Rule::sec_rule_script
                | Rule::sec_action
                | Rule::sec_default_action
                | Rule::update_target
                | Rule::update_action
                | Rule::sec_jwt
                | Rule::setting
        )
    });
    let Some(inner) = inner else {
        return (None, end);
    };
    let at = At { source, base };
    let span = at.span(&inner);
    (Some(directive(inner, at).map(|directive| Statement { directive, span, place: String::new() })), end)
}

/// Where the spans of pairs are: relative to the offset `base` of the text
/// of `source`.
#[derive(Clone, Copy)]
struct At<'s, 'a> {
    source: &'s Source<'a>,
    base: usize,
}

impl At<'_, '_> {
    /// Where `pair` is in the file.
    fn span(self, pair: &Pair<'_, Rule>) -> Span {
        let span = pair.as_span();
        Span {
            start: self.source.file_offset(self.base + span.start()),
            end: self.source.file_offset(self.base + span.end()),
        }
    }
}

type Res<T> = Result<T, SyntaxError>;

/// The error where pest stopped, at an offset relative to the offset
/// `from` of the text.
fn syntax_error(source: &Source<'_>, from: usize, e: &pest::error::Error<Rule>) -> SyntaxError {
    let text = source.text();
    let start = from
        + match e.location {
            pest::error::InputLocation::Pos(p) => p,
            pest::error::InputLocation::Span((s, _)) => s,
        };
    let end = text[start..].find(['\n', '\r']).map_or(text.len(), |n| start + n);
    let kind = if start == end { SyntaxErrorKind::UnexpectedEndOfLine } else { SyntaxErrorKind::InvalidInput };
    SyntaxError { span: Span { start: source.file_offset(start), end: source.file_offset(end) }, kind }
}

/// The directive of a statement.
fn directive<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Res<Directive<'s>> {
    let span = at.span(&pair);
    let rule = pair.as_rule();
    let mut inner = pair.into_inner();
    Ok(match rule {
        Rule::sec_rule => {
            let variables = targets(inner.next().expect("variables"), at)?;
            let operator = operator(inner.next().expect("operator"), at)?;
            let actions = inner.next().map(|a| actions(a, at)).transpose()?.unwrap_or_default();
            Directive::Rule { variables, operator, actions }
        }
        Rule::sec_rule_script => {
            let path = value(inner.next().expect("path"), at);
            if !path.quoted && !path.text.bytes().all(setting::is_path) {
                return Err(refused(path.span, format!("Invalid input: {}", path.text)));
            }
            let Some(list) = inner.next() else {
                return Err(refused(path.span, "SecRuleScript needs actions.".to_string()));
            };
            Directive::Script { path: path.text, actions: actions(list, at)? }
        }
        Rule::sec_action => Directive::Action(actions(inner.next().expect("actions"), at)?),
        Rule::sec_default_action => Directive::default_action(actions(inner.next().expect("actions"), at)?)
            .map_err(|(action, message)| refused(action, message))?,
        Rule::update_target => {
            let by = inner.next().expect("by").as_str().to_ascii_lowercase();
            inner.next().expect("separator");
            let selector = value(inner.next().expect("selector"), at);
            let rules = match by.as_str() {
                "id" => {
                    let id = rule_id("SecRuleUpdateTargetById", &selector.text);
                    Rules::Id(id.map_err(|message| refused(selector.span, message))?)
                }
                "tag" => Rules::Tag(selector.text),
                "msg" => Rules::Msg(selector.text),
                by => unreachable!("`update_by` is Id, Tag or Msg: {by}"),
            };
            Directive::UpdateTarget { rules, variables: targets(inner.next().expect("variables"), at)? }
        }
        Rule::update_action => {
            inner.next().expect("separator");
            let id = value(inner.next().expect("id"), at);
            let id = rule_id("SecRuleUpdateActionById", &id.text).map_err(|message| refused(id.span, message))?;
            Directive::update_action(id, actions(inner.next().expect("actions"), at)?)
                .map_err(|(action, message)| refused(action, message))?
        }
        Rule::sec_jwt => {
            let name = value(inner.next().expect("a name"), at);
            let mut check = JwtCheck::named(&name.text).map_err(|message| refused(name.span, message))?;
            for option in inner {
                let span = at.span(&option);
                let mut parts = option.into_inner();
                let name = parts.next().expect("an option name").as_str();
                let value = parts.next().map_or("", |value| value.as_str());
                // The value is inside its single quotes.
                let value = value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')).unwrap_or(value);
                let value = Latin1(value).to_string_lossy();
                check.set(name, &value).map_err(|message| refused(span, message))?;
            }
            Directive::Jwt(check.complete().map_err(|message| refused(span, message))?)
        }
        Rule::setting => {
            let keyword = inner.next().expect("keyword").as_str();
            let rest = Latin1(inner.next().map_or("", |r| r.as_str()));
            let (setting, value) = setting::read_line(keyword, rest).map_err(|message| refused(span, message))?;
            Directive::Setting { setting, value }
        }
        r => unreachable!("not a directive: {r:?}"),
    })
}

/// A directive value, without the white space and the quotes around it.
struct Value {
    text: String,
    /// Whether it is written in double quotes.
    quoted: bool,
    /// The value as written, quotes included.
    span: Span,
}

/// The value of a `value` or `update_value` pair.
fn value(pair: Pair<'_, Rule>, at: At<'_, '_>) -> Value {
    let span = at.span(&pair);
    let inner = pair.into_inner().next().expect("a value");
    let quoted = inner.as_rule() == Rule::quoted;
    let text = match inner.as_rule() {
        Rule::quoted | Rule::single_quoted_word => inner.into_inner().next().map_or("", |t| t.as_str()),
        _ => inner.as_str(),
    };
    Value { text: Latin1(text).to_string_lossy().into_owned(), quoted, span }
}

fn targets(pair: Pair<'_, Rule>, at: At<'_, '_>) -> Res<Vec<Target>> {
    let target = |target: Pair<'_, Rule>| {
        let span = at.span(&target);
        let mut inner = target.into_inner().peekable();
        let modifier = inner.next_if(|p| p.as_rule() == Rule::modifier);
        let modifier = modifier.map(|m| if m.as_str() == "!" { Modifier::Exclusion } else { Modifier::Count });
        let var = var_ref(inner.next().expect("a variable"), at)?;
        // A quote opens a quoted key or regular expression: what the
        // grammar took as neither is a mistake (`ARGS:'id`, `ARGS:'id'x`,
        // `ARGS:'/a'`), not a key with a quote in it.
        match &var.selector {
            Selector::Key(key) if key.starts_with('\'') => {
                Err(refused(span, format!("Invalid collection key selector: {key}")))
            }
            _ => Ok(Target { modifier, var, span }),
        }
    };
    pair.into_inner().map(target).collect()
}

/// The variable reference of a `var_ref` or `macro_var` pair.
fn var_ref(pair: Pair<'_, Rule>, at: At<'_, '_>) -> Res<VarRef> {
    let span = at.span(&pair);
    let mut inner = pair.into_inner();
    let name = inner.next().expect("a name").as_str();
    // Keys are compared as text: a byte that is not of a UTF-8 character
    // would be replaced with U+FFFD, a key no request has.
    let utf8 = |text: Pair<'_, Rule>| {
        let text = Latin1(text.as_str());
        String::from_utf8(text.bytes().into_owned())
            .map_err(|_| refused(span, format!("The key of {name}:{} is not UTF-8", text.to_string_lossy())))
    };
    let selector = match inner.next() {
        None => Selector::All,
        Some(p) => match p.as_rule() {
            Rule::regex | Rule::regex_quoted | Rule::macro_regex => {
                Selector::Regex(utf8(p.into_inner().next().expect("regex text"))?)
            }
            Rule::key_quoted => Selector::Key(utf8(p.into_inner().next().expect("key text"))?),
            _ => Selector::Key(utf8(p)?),
        },
    };
    let name = VariableName::read(name, &selector).map_err(|message| refused(span, message))?;
    Ok(VarRef { name, selector, span })
}

fn pieces<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Res<Vec<Piece<'s>>> {
    let piece = |p: Pair<'s, Rule>| {
        Ok(match p.as_rule() {
            Rule::macro_ref => {
                Piece::Macro { span: at.span(&p), var: var_ref(p.into_inner().next().expect("macro variable"), at)? }
            }
            _ => Piece::Text(Latin1(p.as_str()).bytes()),
        })
    };
    pair.into_inner().map(piece).collect()
}

fn operator<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Res<Operator<'s>> {
    let span = at.span(&pair);
    let mut inner = pair.into_inner().peekable();
    let negated = inner.next_if(|p| p.as_rule() == Rule::negated).is_some();
    let written = inner.next().expect("an operator");
    let quoted = written.as_rule() == Rule::operator_in_quotes;
    let text = Latin1(written.as_str());
    let (mut name, mut param) = (None, Vec::new());
    for p in written.into_inner() {
        match p.as_rule() {
            Rule::op_name => name = Some(p.into_inner().next().expect("operator name").as_str()),
            _ => param = pieces(p, at)?,
        }
    }
    let read = match name {
        Some(name) => operator::read(name, param, quoted),
        // A regular expression alone.
        None if param.is_empty() => Err("Expecting an operator or a regular expression.".to_string()),
        // `"@lt' 3"`: the name of an operator, followed by something else
        // than a space.
        None if text.0.strip_prefix('@').is_some_and(|name| name.starts_with(|c: char| c.is_ascii_alphabetic())) => {
            Err(format!("Unknown operator: {}", text.to_string_lossy()))
        }
        None => Ok((OperatorName::Rx, param)),
    };
    let (name, param) = read.map_err(|message| refused(span, message))?;
    Ok(Operator { negated, name, param, span })
}

fn actions<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Res<Vec<Action<'s>>> {
    pair.into_inner().map(|p| action(p, at)).collect()
}

fn action<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Res<Action<'s>> {
    let span = at.span(&pair);
    let kind = match pair.as_rule() {
        Rule::plain_action => {
            let name = pair.clone().into_inner().next().expect("an action name").as_str();
            action::from_seclang(name, &Latin1(pair.as_str()).to_string_lossy())
        }
        Rule::macro_action => {
            let mut inner = pair.into_inner();
            let name = inner.next().expect("an action name").as_str();
            let value = inner.next().map(|v| pieces(v, at)).transpose()?.unwrap_or_default();
            Ok(action::with_macros(name).expect("a name of the grammar's `macro_name`")(value))
        }
        Rule::initcol => {
            let mut inner = pair.into_inner();
            inner.next().expect("initcol:");
            let collection = inner.next().expect("a collection").as_str();
            let key = inner.next().map(|v| pieces(v, at)).transpose()?.unwrap_or_default();
            action::initcol(collection, key)
        }
        Rule::setvar => setvar(pair.into_inner().next().expect("setvar body"), at)?,
        r => unreachable!("not an action: {r:?}"),
    };
    match kind {
        Ok(kind) => Ok(Action { kind, span }),
        Err(message) => Err(refused(span, message)),
    }
}

/// The action of a `setvar_body` or `setvar_body_q` pair, or why it is not
/// one.
fn setvar<'s>(body: Pair<'s, Rule>, at: At<'_, '_>) -> Res<Result<ActionKind<'s>, String>> {
    let mut parts = body.into_inner().peekable();
    let unset = parts.next_if(|p| p.as_rule() == Rule::unset).is_some();
    let mut target = parts.next().expect("a target").into_inner();
    let collection = target.next().expect("a collection").as_str();
    let key = pieces(target.next().expect("a key"), at)?;
    let change = match (parts.next(), parts.next()) {
        (Some(op), Some(value)) => {
            let value = pieces(value, at)?;
            match op.as_str() {
                "=+" => VariableChange::Add(value),
                "=-" => VariableChange::Subtract(value),
                _ => VariableChange::Set(value),
            }
        }
        _ if unset => VariableChange::Unset,
        _ => VariableChange::One,
    };
    Ok(action::setvar(collection, key, change))
}
