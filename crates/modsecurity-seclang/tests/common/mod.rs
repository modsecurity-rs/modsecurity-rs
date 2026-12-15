//! What the syntax tests share: a rendering of the syntax tree that
//! snapshots compare, read both ways the crate reads a file.

#![allow(dead_code)] // Each test file uses a part.

use std::fmt::Write;
use std::path::{Path, PathBuf};

use modsecurity_seclang::{
    Action, ActionKind, Directive, Modifier, Operator, Piece, Selector, SetVarOp, Source, Statement, SyntaxError,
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
    match e.kind {
        SyntaxErrorKind::UnexpectedEndOfLine => {
            assert_eq!(e.span.start, e.span.end, "{e:?}");
            "Unexpected end of line.".to_string()
        }
        SyntaxErrorKind::InvalidInput => {
            assert!(e.span.start < e.span.end, "{e:?}");
            let rest: String = config[e.span.start..e.span.end].iter().map(|&b| char::from(b)).collect();
            format!("Invalid input: {rest}")
        }
    }
}

/// The statements read one by one, up to the first error.
fn statement_by_statement(source: &Source<'_>, config: &[u8]) -> (Vec<String>, Option<SyntaxError>) {
    let mut statements = Vec::new();
    let mut from = 0;
    loop {
        match parse_statement(source, from) {
            Ok((Some(s), end)) => {
                statements.push(statement(config, &s));
                assert!(end > from && end <= config.len(), "no progress after {from}: {end}");
                from = end;
            }
            Ok((None, _)) => return (statements, None),
            Err(e) => return (statements, Some(e)),
        }
    }
}

/// A statement of `config`.
fn statement(config: &[u8], s: &Statement<'_>) -> String {
    assert!(s.offset < config.len(), "statement offset {} out of {}", s.offset, config.len());
    let mut out = String::new();
    let o = s.offset;
    match &s.directive {
        Directive::Rule { variables, operator: op, actions: list } => {
            let _ = writeln!(out, "@{o} Rule");
            targets(&mut out, variables);
            operator(&mut out, op);
            optional_actions(&mut out, config, list.as_deref());
        }
        Directive::Script { path, actions: list } => {
            let _ = writeln!(out, "@{o} Script {}", value(path));
            optional_actions(&mut out, config, list.as_deref());
        }
        Directive::Action(list) => {
            let _ = writeln!(out, "@{o} Action");
            actions(&mut out, config, list);
        }
        Directive::DefaultAction(list) => {
            let _ = writeln!(out, "@{o} DefaultAction");
            actions(&mut out, config, list);
        }
        Directive::UpdateTarget { by, selector, variables } => {
            let _ = writeln!(out, "@{o} UpdateTarget by {by:?} {}", value(selector));
            targets(&mut out, variables);
        }
        Directive::UpdateAction { id, actions: list } => {
            let _ = writeln!(out, "@{o} UpdateAction {}", value(id));
            actions(&mut out, config, list);
        }
        Directive::Setting { keyword, rest } => {
            let _ = writeln!(out, "@{o} Setting {keyword} rest {}", q(*rest));
        }
    }
    out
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

fn value(v: &Value<'_>) -> String {
    format!("{}{}", q(v.text), if v.quoted { " (quoted)" } else { "" })
}

fn var_ref(v: &VarRef<'_>) -> String {
    match v.selector {
        Selector::None => v.name.to_string(),
        Selector::Key(k) => format!("{} key {}", v.name, q(k)),
        Selector::Regex(r) => format!("{} regex {}", v.name, q(r)),
    }
}

fn targets(out: &mut String, list: &[Target<'_>]) {
    for t in list {
        let modifier = match t.modifier {
            None => "",
            Some(Modifier::Exclusion) => "!",
            Some(Modifier::Count) => "&",
        };
        let _ = writeln!(out, "  target {modifier}{}", var_ref(&t.var));
    }
}

fn pieces(list: &[Piece<'_>]) -> String {
    let parts: Vec<String> = list
        .iter()
        .map(|p| match p {
            Piece::Text(t) => q(*t),
            Piece::Macro(v) => format!("%{{{}}}", var_ref(v)),
        })
        .collect();
    format!("[{}]", parts.join(" "))
}

fn operator(out: &mut String, o: &Operator<'_>) {
    let _ = writeln!(
        out,
        "  operator{} {} raw {}{} param {}",
        if o.negated { " !" } else { "" },
        o.name.map_or("(no name)".to_string(), |n| format!("@{n}")),
        q(o.raw),
        if o.quoted { " (quoted)" } else { "" },
        pieces(&o.param)
    );
}

fn optional_actions(out: &mut String, config: &[u8], list: Option<&[Action<'_>]>) {
    match list {
        Some(list) => actions(out, config, list),
        None => out.push_str("  (no actions)\n"),
    }
}

fn actions(out: &mut String, config: &[u8], list: &[Action<'_>]) {
    if list.is_empty() {
        out.push_str("  (empty action list)\n");
    }
    for a in list {
        assert!(a.offset < config.len(), "action offset {} out of {}", a.offset, config.len());
        let _ = write!(out, "  @{} ", a.offset);
        let _ = match &a.kind {
            ActionKind::Plain { name, text } => writeln!(out, "{name} {}", q(*text)),
            ActionKind::Macro { name, value } => writeln!(out, "{name}: {}", pieces(value)),
            ActionKind::InitCol { collection, value } => writeln!(out, "initcol {collection} = {}", pieces(value)),
            ActionKind::SetVar { unset, collection, key, op } => {
                let op = match op {
                    None => String::new(),
                    Some((kind, value)) => {
                        let sign = match kind {
                            SetVarOp::Set => "=",
                            SetVarOp::Add => "=+",
                            SetVarOp::Subtract => "=-",
                        };
                        format!(" {sign} {}", pieces(value))
                    }
                };
                writeln!(out, "setvar {}{collection} . {}{op}", if *unset { "!" } else { "" }, pieces(key))
            }
        };
    }
}

/// The root of the repository.
pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The files of `dir` with the extension `ext`, sorted.
pub fn files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.expect("a directory entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .collect();
    v.sort();
    v
}

/// The configuration of each test of a regression JSON file: its rules,
/// one per line, as the regression runner loads them.
pub fn regression_configs(file: &Path) -> Vec<Vec<u8>> {
    use modsecurity_compat::json::{JsonValue, parse_tree};
    let data = std::fs::read(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let tests = match parse_tree(&data).unwrap_or_else(|e| panic!("{}: {e}", file.display())) {
        JsonValue::Array(a) => a,
        other => vec![other],
    };
    tests
        .iter()
        .filter_map(|t| match t.get("rules") {
            Some(JsonValue::Array(lines)) => Some(lines.iter().fold(Vec::new(), |mut rules, l| {
                rules.extend_from_slice(l.as_str().unwrap_or_default());
                rules.push(b'\n');
                rules
            })),
            _ => None,
        })
        .collect()
}
