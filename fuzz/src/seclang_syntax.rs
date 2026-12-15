//! Reads arbitrary bytes with the SecLang grammar alone
//! (`modsecurity-seclang`), without the engine: nothing is applied, so
//! every input is read, `Include` and file names too.
//!
//! The input is read both ways the crate offers: at once (`parse_file`)
//! and statement by statement (`parse_statement`, which the engine uses
//! after a syntax error). Besides not panicking:
//!
//! - when the whole read succeeds, the statement-by-statement read gives
//!   the same statements; when it fails, so does the other (otherwise the
//!   engine would apply a file the grammar refuses, or refuse one it takes);
//! - each statement-by-statement read moves forward;
//! - every offset is inside the text, and the statements come in order.

use modsecurity_seclang::{Source, Statement, parse_file, parse_statement};

/// Runs one input.
pub fn run(data: &[u8]) {
    let source = Source::new(data);
    let text = source.text();
    let (statements, failed) = statement_by_statement(text);
    match parse_file(text) {
        Ok(whole) => {
            let whole: Vec<String> = whole.map(|s| checked(text, &s)).collect();
            assert!(!failed, "read whole, but not statement by statement");
            assert_eq!(whole, statements, "the two reads give different statements");
        }
        Err(e) => {
            assert!(e.offset <= text.len(), "error offset {} out of {}", e.offset, text.len());
            assert!(failed, "{e:?} when read whole, but not statement by statement");
        }
    }
}

/// The statements read one by one (as `Debug` text), and whether a
/// syntax error ended them.
fn statement_by_statement(text: &str) -> (Vec<String>, bool) {
    let mut statements = Vec::new();
    let mut from = 0;
    let mut last = None;
    loop {
        match parse_statement(text, from) {
            Ok((Some(s), end)) => {
                assert!(end > from && end <= text.len(), "no progress after {from}: {end}");
                assert!(last.is_none_or(|last| s.offset > last), "statement at {} after {last:?}", s.offset);
                last = Some(s.offset);
                statements.push(checked(text, &s));
                from = end;
            }
            Ok((None, _)) => return (statements, false),
            Err(e) => {
                assert!(e.offset >= from && e.offset <= text.len(), "error offset {} from {from}", e.offset);
                return (statements, true);
            }
        }
    }
}

/// The statement as `Debug` text, once its offsets are checked.
fn checked(text: &str, s: &Statement<'_>) -> String {
    use modsecurity_seclang::Directive::*;
    assert!(s.offset < text.len(), "statement offset {} out of {}", s.offset, text.len());
    let actions = match &s.directive {
        Rule { actions, .. } | Script { actions, .. } => actions.as_deref().unwrap_or_default(),
        Action(list) | DefaultAction(list) | UpdateAction { actions: list, .. } => list,
        UpdateTarget { .. } | Setting { .. } => &[],
    };
    for a in actions {
        assert!(a.offset > s.offset && a.offset < text.len(), "action offset {} in {}", a.offset, s.offset);
    }
    format!("{s:?}")
}
