//! Conformance against libinjection's SQLi suites: `test-tokens-*` for the
//! tokenizer, `test-folding-*` for folding and `test-sqli-*` for the
//! verdict and fingerprint.

use libinjection::sqli::{Dialect, Kind, Quote, Token, Tokenizer, detect_sqli, fold};
use libinjection::testdata::{Case, cases, trimmed_lines};

fn render(token: &Token) -> String {
    let mut out = format!("{} ", token.kind.symbol() as char);
    out.extend(std::iter::repeat_n('@', usize::from(token.ats)));
    if matches!(token.kind, Kind::String | Kind::Variable) {
        out.extend(token.open.map(char::from));
        out.push_str(&String::from_utf8_lossy(&token.text));
        out.extend(token.close.map(char::from));
    } else {
        out.push_str(&String::from_utf8_lossy(&token.text));
    }
    out
}

fn tokens(case: &Case) -> String {
    let lines: Vec<String> = Tokenizer::new(&case.input, Quote::None, Dialect::Ansi).map(|t| render(&t)).collect();
    lines.join("\n")
}

fn folded(case: &Case) -> String {
    let mut tokenizer = Tokenizer::new(&case.input, Quote::None, Dialect::Ansi);
    let mut out = Vec::new();
    fold(&mut tokenizer, &mut out);
    let lines: Vec<String> = out.iter().map(render).collect();
    lines.join("\n")
}

fn verdict(case: &Case) -> String {
    detect_sqli(&case.input).map(|f| f.fingerprint.to_string()).unwrap_or_default()
}

fn check(prefix: &str, run: fn(&Case) -> String) {
    let cases = cases("sqli-suite", prefix);
    assert!(!cases.is_empty(), "no {prefix} cases");
    let mut failures = Vec::new();
    for (file, case) in cases {
        let got = run(&case);
        if trimmed_lines(&got) != trimmed_lines(&case.expected) {
            failures.push(format!(
                "{file} ({}):\n  input:    {:?}\n  expected: {:?}\n  got:      {:?}",
                case.name,
                String::from_utf8_lossy(&case.input),
                case.expected,
                got
            ));
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn tokens_match_libinjection() {
    check("test-tokens-", tokens);
}

#[test]
fn folding_matches_libinjection() {
    check("test-folding-", folded);
}

#[test]
fn verdicts_match_libinjection() {
    check("test-sqli-", verdict);
}

/// A word that is a keyword at every fourth byte is read in the time its
/// length takes. (Each keyword read to the end of the word first: 128 KB
/// took 0.7 s in a release build, and four times that for twice as much.)
#[test]
fn a_long_word_of_keywords() {
    for unit in ["NOT.", "NOT`"] {
        let input = unit.repeat(256 * 1024);
        let start = std::time::Instant::now();
        assert!(libinjection::detect_sqli(input.as_bytes()).is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{unit}: {:?}", start.elapsed());
    }
}

/// A NUL ends the name of a variable, as white space does (and as in C).
/// (It was part of the name: `@a\0UNION` was one variable, and the
/// statement after it was not seen.)
#[test]
fn a_nul_ends_a_variable_name() {
    for (with_nul, with_space) in
        [(&b"@a\0UNION SELECT 1"[..], &b"@a UNION SELECT 1"[..]), (b"@@a\0UNION SELECT 1", b"@@a UNION SELECT 1")]
    {
        let fingerprint = |input| libinjection::detect_sqli(input).map(|found| found.fingerprint.to_string());
        assert_eq!(fingerprint(with_space).as_deref(), Some("vUE1"));
        assert_eq!(fingerprint(with_nul), fingerprint(with_space));
    }
}

/// A NUL inside a hexadecimal, binary or money literal, or inside the tag
/// of a `$tag$` string, is part of it, as in C (`Tokenizer::span_of_set`).
/// (It ended the literal, as white space does: the statement had one
/// number more than any known fingerprint, and was not detected.)
#[test]
fn a_nul_is_part_of_a_literal() {
    let fingerprint = |input: &[u8]| libinjection::detect_sqli(input).map(|found| found.fingerprint.to_string());
    for (input, expected) in [
        (&b"1 UNION SELECT 0x31\x0032--"[..], "1UE1c"),
        (b"1 UNION SELECT 0b1\x0001--", "1UE1c"),
        (b"1 UNION SELECT x'31\x0032'--", "1UE1c"),
        (b"1 UNION SELECT b'1\x0001'--", "1UE1c"),
        (b"1 UNION SELECT $1\x0032--", "1UE1c"),
        (b"0x31\x0033 union select 1,2,3/*", "1UE1c"),
        (b"1 UNION SELECT $a\x00b$x$a\x00b$--", "1UEsc"),
    ] {
        assert_eq!(fingerprint(input).as_deref(), Some(expected), "{}", input.escape_ascii());
    }
    // A decimal number is not written as a set in C: a NUL ends it.
    assert_eq!(fingerprint(b"1 UNION SELECT 1\x002--"), None);
}
