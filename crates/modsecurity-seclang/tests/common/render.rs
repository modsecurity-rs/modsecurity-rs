//! A rendering of the syntax tree that the snapshot tests compare, read
//! as the engine reads a file and one statement at a time, with the checks that the two reads
//! agree and that every span is where its node is. The fuzz target
//! `seclang_syntax` runs it too (`fuzz/src/seclang_syntax.rs`).

use std::fmt::Write;

use modsecurity_seclang::{
    Action, ActionKind, Directive, MacroString, Modifier, Operator, Piece, Selector, SetVar, Source, Span, Statement,
    Statements, SyntaxError, SyntaxErrorKind, Target, VarRef, statements, statements_one_by_one,
};

/// The syntax tree of `config`, one statement after the other, and the
/// syntax error that ends it, if any.
///
/// The configuration is read as the engine reads it, and one statement at
/// a time, and the two reads must agree: the same statements and the same
/// error; no error when the configuration could be read at once, and one
/// when it could not (otherwise the engine would apply a configuration the
/// grammar refuses).
pub fn render(config: &[u8]) -> String {
    let source = Source::new(config);
    let read = statements(&source);
    let at_once = read.at_once();
    let (whole, whole_error) = rendered(read, config);
    let (one_by_one, error) = rendered(statements_one_by_one(&source), config);
    assert_eq!(whole, one_by_one, "the two reads give different statements");
    assert_eq!(whole_error, error, "the two reads end differently");
    let syntax_error = error.as_ref().is_some_and(|e| !matches!(e.kind, SyntaxErrorKind::Refused(_)));
    assert!(!(at_once && syntax_error), "read at once, but {error:?} one by one");
    assert!(at_once || error.is_some(), "not read at once, and no error one by one");
    let mut out = whole.concat();
    if let Some(e) = error {
        let _ = writeln!(out, "error @{}: {}", e.span.start, message(config, &e));
    }
    out
}

/// The statements of a read, rendered, and the error that ends them.
/// Each statement comes after the one before, and the error after them.
fn rendered(read: Statements<'_, '_>, config: &[u8]) -> (Vec<String>, Option<SyntaxError>) {
    let mut statements = Vec::new();
    let mut after = 0;
    for s in read {
        match s {
            Ok(s) => {
                within(s.span, Span { start: after, end: config.len() }, "the statement");
                after = s.span.end;
                statements.push(statement(config, &s));
            }
            Err(e) => {
                within(e.span, Span { start: after, end: config.len() }, "the error");
                return (statements, Some(e));
            }
        }
    }
    (statements, None)
}

/// The message of a syntax error, as the engine words it.
fn message(config: &[u8], e: &SyntaxError) -> String {
    within(e.span, Span { start: 0, end: config.len() }, "the error");
    match &e.kind {
        SyntaxErrorKind::UnexpectedEndOfLine => {
            assert_eq!(e.span.start, e.span.end, "{e:?}");
            "Unexpected end of line.".to_string()
        }
        SyntaxErrorKind::InvalidInput => {
            assert!(e.span.start < e.span.end, "{e:?}");
            format!("Invalid input: {}", String::from_utf8_lossy(&config[e.span.start..e.span.end]))
        }
        SyntaxErrorKind::Refused(message) => message.clone(),
    }
}

/// Where a node is: `@start..end`, offsets in the bytes of the file.
fn at(s: Span) -> String {
    format!("@{}..{}", s.start, s.end)
}

/// Checks that `inner` is a piece of `outer`.
fn within(inner: Span, outer: Span, what: &str) {
    assert!(
        outer.start <= inner.start && inner.start <= inner.end && inner.end <= outer.end,
        "{what} {inner:?} is not within {outer:?}"
    );
}

/// A statement of `config`, and the nodes of its tree, each with its
/// span. Checks that the spans are where the nodes are: inside the
/// statement, which is inside the file and starts with its keyword.
fn statement(config: &[u8], s: &Statement<'_>) -> String {
    within(s.span, Span { start: 0, end: config.len() }, "the statement");
    assert!(s.span.start < s.span.end, "an empty statement {:?}", s.span);
    let mut r = Render { config, out: String::new(), statement: s.span };
    let o = at(s.span);
    match &s.directive {
        Directive::Rule { variables, operator: op, actions: list } => {
            r.line(format_args!("{o} Rule"));
            r.targets(variables);
            r.operator(op);
            r.actions(list);
        }
        Directive::Script { path, actions: list } => {
            r.line(format_args!("{o} Script {path:?}"));
            r.actions(list);
        }
        Directive::Action(list) => {
            r.line(format_args!("{o} Action"));
            r.actions(list);
        }
        Directive::DefaultAction(list) => {
            r.line(format_args!("{o} DefaultAction"));
            r.actions(list);
        }
        Directive::UpdateTarget { rules, variables } => {
            r.line(format_args!("{o} UpdateTarget {rules:?}"));
            r.targets(variables);
        }
        Directive::UpdateAction { id, actions: list } => {
            r.line(format_args!("{o} UpdateAction {id}"));
            r.actions(list);
        }
        Directive::Setting { name, value } => r.line(format_args!("{o} Setting {name} {value:?}")),
    }
    let keyword = &config[s.span.start..s.span.end];
    assert!(keyword.first().is_some_and(u8::is_ascii_alphabetic), "a statement starts with {keyword:?}");
    r.out
}

/// A text: its bytes in quotes, printable ASCII as it is but for `\` and
/// `"`, which are escaped as other bytes are.
fn quoted(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b' '..=b'~' => out.push(char::from(b)),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out.push('"');
    out
}

/// The rendering of a statement.
struct Render<'c> {
    config: &'c [u8],
    out: String,
    statement: Span,
}

impl Render<'_> {
    fn line(&mut self, line: std::fmt::Arguments<'_>) {
        let _ = writeln!(self.out, "{line}");
    }

    /// The bytes of `span`, checked to be in the statement.
    fn text(&self, span: Span, what: &str) -> &[u8] {
        within(span, self.statement, what);
        &self.config[span.start..span.end]
    }

    /// A variable, checked to start with a letter, as a name does.
    fn var_ref(&self, v: &VarRef) -> String {
        let written = self.text(v.span, "a variable");
        assert!(written.first().is_some_and(u8::is_ascii_alphabetic), "{written:?} at {:?}", v.span);
        let name = v.name.name();
        match &v.selector {
            Selector::All => name.to_string(),
            Selector::Key(k) => format!("{name} key {}", quoted(k.as_bytes())),
            Selector::Regex(r) => format!("{name} regex {}", quoted(r.as_bytes())),
        }
    }

    fn targets(&mut self, list: &[Target]) {
        let mut after = self.statement.start;
        for t in list {
            assert!(t.span.start >= after, "targets out of order at {:?}", t.span);
            after = t.span.end;
            let modifier = match t.modifier {
                None => "",
                Some(Modifier::Exclusion) => "!",
                Some(Modifier::Count) => "&",
            };
            // The variable is the target without its modifier.
            assert_eq!(
                (t.var.span.start, t.var.span.end),
                (t.span.start + modifier.len(), t.span.end),
                "the variable of the target {:?}",
                t.span
            );
            let var = self.var_ref(&t.var);
            self.line(format_args!("  {} target {modifier}{var}", at(t.span)));
        }
    }

    /// The pieces of a value, each macro with its span; checked to be in
    /// order inside `outer`.
    fn pieces(&self, list: &[Piece<'_>], outer: Span) -> String {
        let mut after = outer.start;
        let parts: Vec<String> = list
            .iter()
            .map(|p| match p {
                Piece::Text(t) => quoted(t),
                Piece::Macro { var, span } => {
                    within(*span, outer, "a macro");
                    assert!(span.start >= after, "macros out of order at {span:?}");
                    after = span.end;
                    let written = self.text(*span, "a macro");
                    // `%{VAR}`, or `%{VAR}%`.
                    assert!(written.starts_with(b"%{"), "{written:?}");
                    assert_eq!(var.span.start, span.start + 2, "the variable of the macro {span:?}");
                    assert_eq!(self.config.get(var.span.end), Some(&b'}'), "the variable of the macro {span:?}");
                    assert!(span.end - var.span.end <= 2, "the end of the macro {span:?}");
                    format!("%{{{}}}{}", self.var_ref(var), at(*span))
                }
            })
            .collect();
        format!("[{}]", parts.join(" "))
    }

    fn operator(&mut self, o: &Operator<'_>) {
        self.text(o.span, "the operator");
        let param = self.pieces(&o.param, o.span);
        let negated = if o.negated { "!" } else { "" };
        self.line(format_args!("  {} operator {negated}@{} {param}", at(o.span), o.name.name()));
    }

    fn actions(&mut self, list: &[Action<'_>]) {
        let mut after = self.statement.start;
        for a in list {
            let written = self.text(a.span, "an action");
            assert!(written.first().is_some_and(u8::is_ascii_alphabetic), "an action starts with {written:?}");
            assert!(a.span.start >= after, "actions out of order at {:?}", a.span);
            after = a.span.end;
            let action = self.action(a);
            self.line(format_args!("  {} {action}", at(a.span)));
        }
    }

    fn action(&self, a: &Action<'_>) -> String {
        let string = |name: &str, string: &MacroString<'_>| format!("{name} {}", self.pieces(string, a.span));
        match &a.kind {
            ActionKind::ExpireVar(z) => string("ExpireVar", z),
            ActionKind::LogData(z) => string("LogData", z),
            ActionKind::Msg(z) => string("Msg", z),
            ActionKind::Redirect(z) => string("Redirect", z),
            ActionKind::SetEnv(z) => string("SetEnv", z),
            ActionKind::SetRsc(z) => string("SetRsc", z),
            ActionKind::SetSid(z) => string("SetSid", z),
            ActionKind::SetUid(z) => string("SetUid", z),
            ActionKind::Tag(z) => string("Tag", z),
            ActionKind::InitCol { collection, key } => string(&format!("InitCol {collection:?}"), key),
            ActionKind::SetVar { collection, key, change } => {
                let target = string(&format!("SetVar {collection:?}"), key);
                match change {
                    SetVar::Set(value) => string(&format!("{target} ="), value),
                    SetVar::Add(value) => string(&format!("{target} +="), value),
                    SetVar::Subtract(value) => string(&format!("{target} -="), value),
                    SetVar::One => format!("{target} = 1"),
                    SetVar::Unset => format!("{target} unset"),
                }
            }
            kind => format!("{kind:?}"),
        }
    }
}
