//! SecLang, the configuration language of ModSecurity: what a
//! configuration says, as values.
//!
//! [`statements`] reads a configuration: its [`Statement`]s, in order, up
//! to the first error. This crate knows the whole language, which is
//! closed: its directives ([`setting::SETTINGS`] has the ones that are a
//! keyword and a value), its variables ([`VariableName`]), its operators
//! ([`OperatorName`]), its actions ([`ActionKind`]) and the values each
//! takes. A name the language does not have, or a value that an action does
//! not take, is an error of the configuration as a missing quote is, and
//! whoever reads the statements (the engine) gets values, never text to
//! read again. What is left to the engine is what more than the language
//! decides: the parameters of the operators, the regular expressions, and
//! the files and scripts a directive names.
//!
//! [`json`] reads the same statements from a configuration written in
//! JSON.
//!
//! Every part of a statement and every error has a [`Span`]: offsets in
//! the bytes of the file, which [`Source::position`] gives as a line and a
//! column.
//!
//! Configuration files are bytes. The grammar (`seclang.pest`) reads them
//! as text with one `char` per byte (Latin-1), so that any byte is accepted
//! where it accepts "any character". The texts of the tree are the
//! original bytes ([`Piece::Text`]), or a `String` where the engine
//! compares or shows them.
//!
//! ```
//! use modsecurity_seclang::{Directive, Source, statements};
//!
//! let source = Source::new(b"SecRule ARGS \"@rx attack\" \"id:1,deny\"\n");
//! let mut statements = statements(&source);
//! let statement = statements.next().unwrap().unwrap();
//! assert!(matches!(statement.directive, Directive::Rule { .. }));
//! assert!(statements.next().is_none());
//! ```

#![forbid(unsafe_code)]

// The code `pest_derive` generates without pest's `std` feature names
// `::alloc`.
extern crate alloc;

pub mod action;
pub mod json;
pub mod operator;
pub mod setting;
pub mod values;
pub mod variable;

pub use action::{ActionKind, Ctl, MacroString, SetVar};
pub use operator::OperatorName;
pub use variable::{Selector, VariableName};

use std::borrow::Cow;

use values::Id;

use pest::Parser;
use pest::iterators::{Pair, Pairs};
use pest_derive::Parser;

#[derive(Parser)]
#[grammar = "seclang.pest"]
struct SecLang;

/// A configuration: its bytes, and the text the grammar reads, with one
/// `char` per byte.
pub struct Source<'a> {
    bytes: &'a [u8],
    text: Cow<'a, str>,
    /// The offsets in the file of its bytes above 0x7f, in order: each is
    /// two bytes of `text`. Empty for an ASCII file, whose text is itself.
    high: Vec<usize>,
    /// The offsets in the file of its line feeds, in order.
    line_feeds: Vec<usize>,
}

/// A line and a column of a configuration, from 1. The column counts the
/// bytes of the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

impl<'a> Source<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        let line_feeds = memchr::memchr_iter(b'\n', bytes).collect();
        // ASCII is its own Latin-1 text (the usual case): no copy.
        match std::str::from_utf8(bytes) {
            Ok(s) if s.is_ascii() => Source { bytes, text: Cow::Borrowed(s), high: Vec::new(), line_feeds },
            _ => Source {
                bytes,
                text: Cow::Owned(bytes.iter().map(|&b| char::from(b)).collect()),
                high: (0..bytes.len()).filter(|&i| !bytes[i].is_ascii()).collect(),
                line_feeds,
            },
        }
    }

    /// The bytes of the file.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The line and the column of the offset `at` of the file (a line feed
    /// is the last byte of its line).
    pub fn position(&self, at: usize) -> Position {
        let line = self.line_feeds.partition_point(|&f| f < at);
        let line_start = if line == 0 { 0 } else { self.line_feeds[line - 1] + 1 };
        Position { line: line + 1, column: at - line_start + 1 }
    }

    /// The offset in the file of a line and a column.
    fn offset(&self, at: Position) -> usize {
        let line_start = if at.line == 1 { 0 } else { self.line_feeds[at.line - 2] + 1 };
        (line_start + at.column - 1).min(self.bytes.len())
    }

    /// The text the grammar reads.
    fn text(&self) -> &str {
        &self.text
    }

    /// The offset in the file of the offset `at` of the text.
    fn file_offset(&self, at: usize) -> usize {
        // The `i`th byte above 0x7f is at `high[i] + i` in the text: how
        // many are before `at`.
        let (mut lo, mut hi) = (0, self.high.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.high[mid] + mid < at { lo = mid + 1 } else { hi = mid }
        }
        at - lo
    }
}

/// A piece of the text the grammar read (one `char` per byte of the file),
/// which is not the file's text when the file is not ASCII.
#[derive(Clone, Copy)]
struct Text<'a>(&'a str);

impl<'a> Text<'a> {
    /// The bytes of the file.
    fn bytes(self) -> Cow<'a, [u8]> {
        if self.0.is_ascii() {
            return Cow::Borrowed(self.0.as_bytes());
        }
        // Every char of a `Source` is below 256.
        Cow::Owned(self.0.chars().map(|c| c as u8).collect())
    }

    /// The bytes of the file as UTF-8 (each byte that is not of a UTF-8
    /// character replaced with U+FFFD).
    fn to_string_lossy(self) -> Cow<'a, str> {
        if self.0.is_ascii() {
            return Cow::Borrowed(self.0);
        }
        Cow::Owned(String::from_utf8_lossy(&self.bytes()).into_owned())
    }
}

/// One directive of a configuration.
#[derive(Debug)]
pub enum Directive<'a> {
    /// `SecRule VARIABLES OPERATOR [ACTIONS]`
    Rule { variables: Vec<Target>, operator: Operator<'a>, actions: Vec<Action<'a>> },
    /// `SecRuleScript PATH ACTIONS`
    Script { path: String, actions: Vec<Action<'a>> },
    /// `SecAction ACTIONS`
    Action(Vec<Action<'a>>),
    /// `SecDefaultAction ACTIONS`: the only property among them is `phase`.
    DefaultAction(Vec<Action<'a>>),
    /// `SecRuleUpdateTargetBy{Id,Tag,Msg} SELECTOR VARIABLES`
    UpdateTarget { rules: Rules, variables: Vec<Target> },
    /// `SecRuleUpdateActionById ID ACTIONS`: none of them is a property.
    UpdateAction { id: Id, actions: Vec<Action<'a>> },
    /// Every other directive, a keyword and a value: its name as
    /// [`setting::SETTINGS`] writes it, and the value (for a choice of
    /// words, the word as it is there; empty for a directive without one).
    Setting { name: &'static str, value: String },
}

/// The rules a `SecRuleUpdateTargetBy...` updates: the ones with this id,
/// `tag` or `msg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rules {
    Id(Id),
    Tag(String),
    Msg(String),
}

/// A rule target: a variable, possibly excluded (`!`) or counted (`&`).
#[derive(Debug)]
pub struct Target {
    pub modifier: Option<Modifier>,
    pub var: VarRef,
    /// The target as written, the modifier included.
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modifier {
    /// `!VAR`
    Exclusion,
    /// `&VAR`
    Count,
}

/// A variable reference: `ARGS`, `ARGS:foo`, `ARGS:/regex/`.
#[derive(Debug)]
pub struct VarRef {
    pub name: VariableName,
    pub selector: Selector,
    /// The name and the selector.
    pub span: Span,
}

/// A piece of a string that may contain `%{VAR}` macros.
#[derive(Debug)]
pub enum Piece<'a> {
    Text(Cow<'a, [u8]>),
    /// `%{VAR}`: the variable, and the macro as written.
    Macro {
        var: VarRef,
        span: Span,
    },
}

/// The operator of a `SecRule`.
#[derive(Debug)]
pub struct Operator<'a> {
    pub negated: bool,
    /// (A parameter alone is a regular expression: `@rx`.)
    pub name: OperatorName,
    /// Empty for an operator without one.
    pub param: MacroString<'a>,
    pub span: Span,
}

/// An action, and where it is written.
#[derive(Debug)]
pub struct Action<'a> {
    pub kind: ActionKind<'a>,
    pub span: Span,
}

/// A directive, and where it is written.
#[derive(Debug)]
pub struct Statement<'a> {
    pub directive: Directive<'a>,
    /// From its keyword to the end of its last line, without the line end.
    /// The parts of a directive written in JSON all have the span of the
    /// directive.
    pub span: Span,
    /// What an error about the directive starts with: which one it is in
    /// the list of a JSON document (`directives[3]: `). Empty in SecLang.
    pub place: String,
}

/// A piece of a configuration: the offsets `start..end` in the bytes of the
/// file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// An error of a configuration: where it is, and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    /// From where the grammar stopped to the end of that line, or what is
    /// refused.
    pub span: Span,
    pub kind: SyntaxErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyntaxErrorKind {
    /// The line (or the text) ended where the directive needs more: the
    /// span is empty.
    UnexpectedEndOfLine,
    /// The grammar takes nothing that starts here: the span is the text
    /// that is left on the line.
    InvalidInput,
    /// The language has no such name, or it does not take the value: the
    /// message. The span is the part of the directive that is refused.
    Refused(String),
}

/// Reads the statements of a configuration, in order: each is read when
/// it is asked for, and the first syntax error ends them.
///
/// A whole configuration is read at once, which is the fastest. When it
/// has a syntax error, the statements before the error are read one by
/// one instead (with the blank lines and comments before each), each when
/// it is asked for: a reader that applies each statement before it asks
/// for the next applies those before the error, in order, and stops at the
/// first that fails (as ModSecurity does, when the error is after an
/// `Include` that fails, for instance).
pub fn statements<'s, 'a>(source: &'s Source<'a>) -> Statements<'s, 'a> {
    let read = match SecLang::parse(Rule::file, source.text()) {
        Ok(file) => Read::Whole(file.into_iter().next().expect("a file").into_inner()),
        Err(_) => Read::OneByOne { from: 0 },
    };
    Statements { source, read }
}

/// [`statements`], read one by one even when the configuration has no
/// syntax error: the tests compare both reads.
#[doc(hidden)]
pub fn statements_one_by_one<'s, 'a>(source: &'s Source<'a>) -> Statements<'s, 'a> {
    Statements { source, read: Read::OneByOne { from: 0 } }
}

/// The statements of a configuration ([`statements`]), and the syntax
/// error that ends them.
pub struct Statements<'s, 'a> {
    source: &'s Source<'a>,
    read: Read<'s>,
}

enum Read<'s> {
    /// The configuration, read at once: the pairs of its statements.
    Whole(Pairs<'s, Rule>),
    /// The next statement is read from the offset `from` of the text.
    OneByOne { from: usize },
    /// After a syntax error.
    Done,
}

impl Statements<'_, '_> {
    /// Whether the configuration was read at once (it has no syntax
    /// error): the tests check that reading it one by one agrees.
    #[doc(hidden)]
    pub fn at_once(&self) -> bool {
        matches!(self.read, Read::Whole(_))
    }
}

impl<'s> Iterator for Statements<'s, '_> {
    type Item = Result<Statement<'s>, SyntaxError>;

    fn next(&mut self) -> Option<Self::Item> {
        let source = self.source;
        match &mut self.read {
            Read::Whole(pairs) => {
                let statement = pairs
                    .by_ref()
                    .filter(|p| p.as_rule() == Rule::directive_statement)
                    .find_map(|p| statement_from_pair(source, 0, p).0);
                if let Some(Err(_)) = statement {
                    self.read = Read::Done;
                }
                statement
            }
            &mut Read::OneByOne { from } => {
                let pair = match SecLang::parse(Rule::statement, &source.text()[from..]) {
                    Ok(mut pairs) => pairs.next().expect("a statement"),
                    Err(e) => {
                        self.read = Read::Done;
                        return Some(Err(syntax_error(source, from, &e)));
                    }
                };
                // A statement, or the end of the text.
                match statement_from_pair(source, from, pair) {
                    (Some(statement), end) => {
                        assert!(end > from, "no progress at {from}");
                        self.read = if statement.is_ok() { Read::OneByOne { from: end } } else { Read::Done };
                        Some(statement)
                    }
                    (None, _) => {
                        self.read = Read::Done;
                        None
                    }
                }
            }
            Read::Done => None,
        }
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

/// The part of a directive at `span` is refused, for the reason `message`.
fn refused(span: Span, message: String) -> SyntaxError {
    SyntaxError { span, kind: SyntaxErrorKind::Refused(message) }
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
        Rule::sec_default_action => default_action(actions(inner.next().expect("actions"), at)?)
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
            update_action(id, actions(inner.next().expect("actions"), at)?)
                .map_err(|(action, message)| refused(action, message))?
        }
        Rule::setting => {
            let keyword = inner.next().expect("keyword").as_str();
            let rest = Text(inner.next().map_or("", |r| r.as_str()));
            let (name, value) = setting::read_line(keyword, rest).map_err(|message| refused(span, message))?;
            Directive::Setting { name, value }
        }
        r => unreachable!("not a directive: {r:?}"),
    })
}

/// `SecDefaultAction`, or the action it cannot have and why: it takes the
/// phase it is for, and no other property of a rule.
fn default_action(actions: Vec<Action<'_>>) -> Result<Directive<'_>, (Span, String)> {
    let property = |a: &Action<'_>| Some((a.span, a.kind.property().filter(|name| *name != "phase")?));
    match actions.iter().find_map(property) {
        Some((span, name)) => {
            Err((span, format!("The action '{name}' is not suitable to be part of the SecDefaultActions")))
        }
        None => Ok(Directive::DefaultAction(actions)),
    }
}

/// `SecRuleUpdateActionById`, or the action it cannot have and why. The
/// properties make a rule what it is: a loaded rule cannot be given
/// another.
fn update_action(id: Id, actions: Vec<Action<'_>>) -> Result<Directive<'_>, (Span, String)> {
    match actions.iter().find_map(|a| Some((a.span, a.kind.property()?))) {
        Some((span, name)) => {
            Err((span, format!("SecRuleUpdateActionById: the action `{name}' of a rule cannot be updated. ")))
        }
        None => Ok(Directive::UpdateAction { id, actions }),
    }
}

/// The id of the rule that `directive` names.
fn rule_id(directive: &str, input: &str) -> Result<Id, String> {
    values::id(input).ok_or_else(|| {
        format!("{directive}: failed to load:The input \"{input}\" does not seems to be a valid rule id.. ")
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
    Value { text: Text(text).to_string_lossy().into_owned(), quoted, span }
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
        let text = Text(text.as_str());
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
            _ => Piece::Text(Text(p.as_str()).bytes()),
        })
    };
    pair.into_inner().map(piece).collect()
}

fn operator<'s>(pair: Pair<'s, Rule>, at: At<'_, '_>) -> Res<Operator<'s>> {
    let span = at.span(&pair);
    let mut inner = pair.into_inner().peekable();
    let negated = inner.next_if(|p| p.as_rule() == Rule::negated).is_some();
    let written = inner.next().expect("an operator");
    let quoted = written.as_rule() == Rule::op_raw_q;
    let text = Text(written.as_str());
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
            action::plain(name, &Text(pair.as_str()).to_string_lossy())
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
                "=+" => SetVar::Add(value),
                "=-" => SetVar::Subtract(value),
                _ => SetVar::Set(value),
            }
        }
        _ if unset => SetVar::Unset,
        _ => SetVar::One,
    };
    Ok(action::setvar(collection, key, change))
}

#[cfg(test)]
mod tests {
    use super::{Position, Source};

    /// The offsets of the grammar's text map to those of the file as
    /// counting the bytes does, and the line and column of an offset are
    /// those counting the line feeds gives, on every input of up to 8 bytes
    /// over an ASCII letter, a line feed and two bytes above 0x7f.
    #[test]
    fn offsets_and_positions() {
        let alphabet = [b'a', b'\n', 0xe9, 0xff];
        for len in 0..=8u32 {
            for n in 0..alphabet.len().pow(len) {
                let file: Vec<u8> = (0..len).map(|i| alphabet[n / alphabet.len().pow(i) % alphabet.len()]).collect();
                let source = Source::new(&file);
                for at in 0..=file.len() {
                    // A byte above 0x7f is two bytes of the text.
                    let text = file[..at].iter().map(|&b| if b.is_ascii() { 1 } else { 2 }).sum::<usize>();
                    assert_eq!(source.file_offset(text), at, "{file:x?} at {text}");
                    let before = &file[..at];
                    let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
                    let column = at - before.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1) + 1;
                    assert_eq!(source.position(at), Position { line, column }, "{file:x?} at {at}");
                    assert_eq!(source.offset(Position { line, column }), at, "{file:x?} at {at}");
                }
            }
        }
    }
}
