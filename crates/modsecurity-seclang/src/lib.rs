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
mod grammar;
pub mod json;
pub mod jwt;
pub mod operator;
pub mod setting;
mod source;
pub mod transformation;
pub mod values;
pub mod variable;

pub use action::{ActionKind, Ctl, MacroString, VariableChange};
pub use grammar::{Statements, statements};
pub use jwt::JwtCheck;
pub use operator::OperatorName;
pub use setting::Setting;
pub use source::{Position, Source, Span};
pub use transformation::TransformationName;
pub use variable::{Selector, VariableName};

use std::borrow::Cow;

use values::Id;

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
    /// `SecJwt NAME OPTIONS`
    Jwt(JwtCheck),
    /// Every other directive, a keyword and a value: which one it is, and
    /// the value (for a choice of words, the word as [`setting::SETTINGS`]
    /// writes it; empty for a directive without one).
    Setting { setting: Setting, value: String },
}

impl<'a> Directive<'a> {
    /// `SecDefaultAction`, or the action it cannot have and why: it takes the
    /// phase it is for, and no other property of a rule.
    pub(crate) fn default_action(actions: Vec<Action<'a>>) -> Result<Self, (Span, String)> {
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
    pub(crate) fn update_action(id: Id, actions: Vec<Action<'a>>) -> Result<Self, (Span, String)> {
        match actions.iter().find_map(|a| Some((a.span, a.kind.property()?))) {
            Some((span, name)) => {
                Err((span, format!("SecRuleUpdateActionById: the action `{name}' of a rule cannot be updated. ")))
            }
            None => Ok(Directive::UpdateAction { id, actions }),
        }
    }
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

/// The part of a directive at `span` is refused, for the reason `message`.
pub(crate) fn refused(span: Span, message: String) -> SyntaxError {
    SyntaxError { span, kind: SyntaxErrorKind::Refused(message) }
}

/// The id of the rule that `directive` names.
pub(crate) fn rule_id(directive: &str, input: &str) -> Result<Id, String> {
    values::id(input).ok_or_else(|| {
        format!("{directive}: failed to load:The input \"{input}\" does not seems to be a valid rule id.. ")
    })
}
