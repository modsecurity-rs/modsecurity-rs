//! Which expressions `@rx` says do not match a plain value, one of ASCII
//! letters and digits only (`Operator::never_matches_plain`): a rule is not
//! given such a value, so a wrong answer is an attack that is not seen.

use super::Rx;
use crate::test_support::eval;
use crate::{Operator, Param};

fn never(pattern: &str) -> bool {
    Rx::new(Param::from_text(pattern), false).is_ok_and(|op| op.never_matches_plain())
}

#[test]
fn what_an_expression_needs() {
    for needs_more in [
        r"<script",
        r"(?i)union\s+select\s*\(",
        r"^\d+\.\d+$",
        r"[;|]\s*(?:ls|cat)\b",
        r"a++-",
        r#"[\x5c'"]+"#,
        r"[[:punct:]]x",
        r"x{2,3}-",
        r"(?:'|<)a",
    ] {
        assert!(never(needs_more), "{needs_more}");
    }
    for may_match in [
        "",
        "abc",
        "(?i)select",
        r"^\w+$",
        "a.c",
        r"a\s*b",
        "(?:<|x)y",
        "[^<]",
        r"a\b",
        "x?",
        r"\x41",
        // It needs a space, but PCRE2 keeps only the last letter it needs.
        r"(?i)union\s+select",
        // Once taken for expressions that need another byte.
        "[[:<:]]admin[[:>:]]",
        "(?x)^[ -~]+$",
        // `(?i)` in UTF mode: the Kelvin sign is a `k`.
        r"(*UTF)(?i)\x{212a}",
        "(*ACCEPT)<",
        "(?:a|(*ACCEPT))-",
    ] {
        assert!(!never(may_match), "{may_match}");
    }
}

/// The plain strings an expression is most likely to match: the runs
/// of letters and digits it is written with, alone and joined.
fn candidates(pattern: &str) -> Vec<Vec<u8>> {
    let runs: Vec<&str> = pattern.split(|c: char| !c.is_ascii_alphanumeric()).filter(|r| !r.is_empty()).collect();
    let mut all: Vec<Vec<u8>> = vec![Vec::new(), b"a".to_vec(), b"0".to_vec(), b"aA0zZ9".to_vec()];
    for (i, run) in runs.iter().enumerate() {
        all.push(run.as_bytes().to_vec());
        all.push(run.to_ascii_uppercase().into_bytes());
        if let Some(next) = runs.get(i + 1) {
            all.push(format!("{run}{next}").into_bytes());
            all.push(format!("x{run}{next}1").into_bytes());
        }
    }
    all.push(runs.concat().into_bytes());
    all
}

/// The matching agrees: an expression said not to match a plain value does
/// not match the plain strings made of its own letters and digits.
fn check(pattern: &str) -> bool {
    if !never(pattern) {
        return false;
    }
    let op = Rx::new(Param::from_text(pattern), false).unwrap();
    for value in candidates(pattern) {
        assert!(!eval(&op, &value), "{pattern} matches {:?}", String::from_utf8_lossy(&value));
    }
    true
}

#[test]
fn the_matching_agrees_on_generated_expressions() {
    let pieces = [
        "a",
        "B",
        "7",
        "ab",
        "<",
        "=",
        ";",
        " ",
        "-",
        "_",
        ".",
        r"\.",
        r"\s",
        r"\S",
        r"\w",
        r"\W",
        r"\d",
        r"\D",
        r"\b",
        "^",
        "$",
        "[a-z]",
        "[^a-z]",
        "[^<>]",
        r"[\s;]",
        "[0-9a-f]",
        r"[\w-]",
        "[[:alpha:]]",
        "[[:punct:]]",
        "[[:^alpha:]]",
        "[[:word:]]",
        "[[:digit:][:punct:]]",
        // PCRE2's word boundaries.
        "[[:<:]]",
        "[[:>:]]",
        "[[:foo:]]",
        "[]a]",
        "[^]a]",
        r"\x41",
        r"\x3c",
        "(?:",
        "(",
        ")",
        "|",
        "*",
        "+",
        "?",
        "{2}",
        "{0,3}",
        "*?",
        "(?i)",
        "(?i:",
        r"\(",
        r"\[",
        r"\\",
        r"\K",
        "(?=",
        "(?!",
        "(?<=",
        "(?x)",
        "(*ACCEPT)",
        "(?1)",
        "'",
        "\"",
        "/",
        "%",
        "&",
    ];
    use rand::{Rng, SeedableRng};
    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    let (mut decided, mut tried) = (0, 0);
    for _ in 0..200_000 {
        let n = rng.random_range(1..=8);
        let pattern: String = (0..n).map(|_| pieces[rng.random_range(0..pieces.len())]).collect();
        tried += 1;
        decided += u32::from(check(&pattern));
    }
    // The test means something: many of the expressions are decided.
    assert!(decided > tried / 50, "{decided} of {tried}");
}

/// The expressions of an OWASP CRS checkout (`CRS_DIR`), when there is
/// one.
#[test]
fn the_matching_agrees_on_the_crs() {
    let Some(dir) = std::env::var_os("CRS_DIR") else { return };
    let (mut decided, mut all) = (0, 0);
    for entry in std::fs::read_dir(std::path::Path::new(&dir).join("rules")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "conf") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for line in text.lines().filter(|l| l.trim_start().starts_with("SecRule ")) {
            let Some(at) = line.find("\"@rx ") else { continue };
            let pattern = line[at + 5..].trim_end().trim_end_matches('\\').trim_end();
            let Some(pattern) = pattern.strip_suffix('"') else { continue };
            all += 1;
            decided += u32::from(check(&pattern.replace("\\\"", "\"")));
        }
    }
    println!("CRS: {decided} of {all} @rx expressions never match a plain value");
    assert!(decided > all / 3, "{decided} of {all}");
}
