//! A rendering of the syntax tree that the snapshot tests compare, read
//! both ways the crate reads a file, with the checks that the two reads
//! agree and that every span is where its node is. The fuzz target
//! `seclang_syntax` runs it too (`fuzz/src/seclang_syntax.rs`).

use std::fmt::Write;

use modsecurity_seclang::{
    Action, ActionKind, Directive, Modifier, Operator, Piece, Selector, SetVarOp, Source, Span, Statement, SyntaxError,
    SyntaxErrorKind, Target, Text, Value, VarRef, parse_file, parse_statement,
};

/// The syntax tree of `config`, one statement after the other, and the
/// syntax error that ends it, if any.
///
/// The configuration is read at once and statement by statement, and the
/// two reads must agree: the same statements when the whole read succeeds,
/// an error from both when it fails (the engine reads the statements before
/// an error one by one, and reports the error the second read finds).
pub fn render(config: &[u8]) -> String {
    let source = Source::new(config);
    let (statements, error) = statement_by_statement(&source, config);
    match parse_file(&source) {
        Ok(whole) => {
            let whole: Vec<String> = whole.map(|s| statement(config, &s)).collect();
            assert!(error.is_none(), "read whole, but {error:?} statement by statement");
            assert_eq!(whole, statements, "the two reads give different statements");
        }
        Err(e) => assert!(error.is_some(), "{e:?} when read whole, but not statement by statement"),
    }
    let mut out = statements.concat();
    if let Some(e) = error {
        let _ = writeln!(out, "error @{}: {}", e.span.start, message(config, &e));
    }
    out
}

/// The message of a syntax error, as the engine words it.
fn message(config: &[u8], e: &SyntaxError) -> String {
    within(e.span, Span { start: 0, end: config.len() }, "the error");
    match e.kind {
        SyntaxErrorKind::UnexpectedEndOfLine => {
            assert_eq!(e.span.start, e.span.end, "{e:?}");
            "Unexpected end of line.".to_string()
        }
        SyntaxErrorKind::InvalidInput => {
            assert!(e.span.start < e.span.end, "{e:?}");
            format!("Invalid input: {}", String::from_utf8_lossy(&config[e.span.start..e.span.end]))
        }
    }
}

/// The statements read one by one, up to the first error. Each read
/// moves forward, and what it finds is after where it started.
fn statement_by_statement(source: &Source<'_>, config: &[u8]) -> (Vec<String>, Option<SyntaxError>) {
    let mut statements = Vec::new();
    let mut from = 0;
    loop {
        match parse_statement(source, from) {
            Ok((Some(s), end)) => {
                assert!(end > from && end <= config.len(), "no progress after {from}: {end}");
                within(s.span, Span { start: from, end }, "the statement");
                statements.push(statement(config, &s));
                from = end;
            }
            Ok((None, _)) => return (statements, None),
            Err(e) => {
                within(e.span, Span { start: from, end: config.len() }, "the error");
                return (statements, Some(e));
            }
        }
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
            r.optional_actions(list.as_deref());
        }
        Directive::Script { path, actions: list } => {
            let path = r.value(path);
            r.line(format_args!("{o} Script {path}"));
            r.optional_actions(list.as_deref());
        }
        Directive::Action(list) => {
            r.line(format_args!("{o} Action"));
            r.actions(list);
        }
        Directive::DefaultAction(list) => {
            r.line(format_args!("{o} DefaultAction"));
            r.actions(list);
        }
        Directive::UpdateTarget { by, selector, variables } => {
            let selector = r.value(selector);
            r.line(format_args!("{o} UpdateTarget by {by:?} {selector}"));
            r.targets(variables);
        }
        Directive::UpdateAction { id, actions: list } => {
            let id = r.value(id);
            r.line(format_args!("{o} UpdateAction {id}"));
            r.actions(list);
        }
        Directive::Setting { keyword, rest } => {
            r.line(format_args!("{o} Setting {keyword} rest {}", q(*rest)));
        }
    }
    let keyword = &config[s.span.start..s.span.end];
    assert!(keyword.first().is_some_and(u8::is_ascii_alphabetic), "a statement starts with {keyword:?}");
    r.out
}

/// A piece of the text: its original bytes in quotes, printable ASCII as
/// it is but for `\` and `"`, which are escaped as other bytes are.
pub fn q(t: Text<'_>) -> String {
    let mut out = String::from("\"");
    for &b in t.bytes().iter() {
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

    fn value(&self, v: &Value<'_>) -> String {
        let written = self.text(v.span, "a value");
        if v.quoted {
            assert!(written.len() >= 2 && written.starts_with(b"\"") && written.ends_with(b"\""), "{written:?}");
        } else {
            assert!(!written.is_empty(), "an empty value at {:?}", v.span);
        }
        format!("{}{} {}", q(v.text), if v.quoted { " (quoted)" } else { "" }, at(v.span))
    }

    /// A variable, checked to start with its name.
    fn var_ref(&self, v: &VarRef<'_>) -> String {
        let written = self.text(v.span, "a variable");
        assert!(written.starts_with(v.name.as_bytes()), "{:?} at {:?} is not {}", written, v.span, v.name);
        match v.selector {
            Selector::None => {
                assert_eq!(written, v.name.as_bytes(), "a variable without a selector");
                v.name.to_string()
            }
            Selector::Key(k) => format!("{} key {}", v.name, q(k)),
            Selector::Regex(r) => format!("{} regex {}", v.name, q(r)),
        }
    }

    fn targets(&mut self, list: &[Target<'_>]) {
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
                Piece::Text(t) => q(*t),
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
        let written = self.text(o.span, "the operator");
        // The operator as written ends with its raw text (and a quote).
        let raw = o.raw.bytes();
        let unquoted = if o.quoted { written.strip_suffix(b"\"").expect("a closing quote") } else { written };
        assert!(unquoted.ends_with(&raw), "{written:?} does not end with {raw:?}");
        let param = self.pieces(&o.param, o.span);
        self.line(format_args!(
            "  {} operator{} {} raw {}{} param {param}",
            at(o.span),
            if o.negated { " !" } else { "" },
            o.name.map_or("(no name)".to_string(), |n| format!("@{n}")),
            q(o.raw),
            if o.quoted { " (quoted)" } else { "" },
        ));
    }

    fn optional_actions(&mut self, list: Option<&[Action<'_>]>) {
        match list {
            Some(list) => self.actions(list),
            None => self.out.push_str("  (no actions)\n"),
        }
    }

    fn actions(&mut self, list: &[Action<'_>]) {
        if list.is_empty() {
            self.out.push_str("  (empty action list)\n");
        }
        let mut after = self.statement.start;
        for a in list {
            let written = self.text(a.span, "an action");
            assert!(a.span.start >= after, "actions out of order at {:?}", a.span);
            after = a.span.end;
            let s = at(a.span);
            let line = match &a.kind {
                ActionKind::Plain { name, text } => {
                    assert_eq!(written, &*text.bytes(), "the text of the action {s}");
                    format!("{name} {}", q(*text))
                }
                ActionKind::Macro { name, value } => format!("{name}: {}", self.pieces(value, a.span)),
                ActionKind::InitCol { collection, value } => {
                    format!("initcol {collection} = {}", self.pieces(value, a.span))
                }
                ActionKind::SetVar { unset, collection, key, op } => {
                    let op = match op {
                        None => String::new(),
                        Some((kind, value)) => {
                            let sign = match kind {
                                SetVarOp::Set => "=",
                                SetVarOp::Add => "=+",
                                SetVarOp::Subtract => "=-",
                            };
                            format!(" {sign} {}", self.pieces(value, a.span))
                        }
                    };
                    let key = self.pieces(key, a.span);
                    format!("setvar {}{collection} . {key}{op}", if *unset { "!" } else { "" })
                }
            };
            self.line(format_args!("  {s} {line}"));
        }
    }
}
