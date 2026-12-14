//! Whether a regular expression can match a plain value: one of ASCII
//! letters and digits only.
//!
//! Most values of a request are plain (`42`, `en`, a session id), and
//! most expressions that look for an attack need a byte that is not (a
//! quote, a bracket, a space). [`never_matches_plain`] tells so from the
//! expression, when the rule is loaded, and such a rule need not look at
//! a plain value at all.
//!
//! PCRE2 runs the expressions; this reads them with `regex-syntax`, which
//! accepts fewer. The answer is `false` ("it may match") for an expression
//! it does not accept and for the few it reads differently, and otherwise
//! comes from the syntax tree alone, taking every assertion (`^`, `\b`)
//! as satisfied. So `true` is never said of an expression that matches a
//! plain value.

use regex_syntax::ParserBuilder;
use regex_syntax::hir::{Class, Hir, HirKind};

/// Whether no value of ASCII letters and digits only matches `pattern`
/// (a PCRE2 expression, as `@rx` compiles it).
pub fn never_matches_plain(pattern: &[u8]) -> bool {
    let Ok(pattern) = std::str::from_utf8(pattern) else { return false };
    if !pattern.is_ascii() || reads_differently(pattern) {
        return false;
    }
    // Bytes, as PCRE2 without UTF: `\w` and `(?i)` are ASCII.
    match ParserBuilder::new().utf8(false).unicode(false).build().parse(pattern) {
        Ok(hir) => !can_be_plain(&hir),
        Err(_) => false,
    }
}

/// Whether `regex-syntax` may read a character class of `pattern` as
/// something smaller than PCRE2 does: a class inside a class (`[a[b]]`,
/// to PCRE2 the class `[a[b]` and a `]`) and the set operators (`&&`,
/// `--`, `~~`, to PCRE2 the characters). POSIX classes (`[[:alpha:]]`)
/// mean the same to both. And any class of an expression that turns the
/// verbose mode on (`(?x)`), in which `regex-syntax` skips the spaces and
/// the `#` comments inside a class too, and PCRE2 outside of classes
/// only: `(?x)[ -~]` is `[-~]` to the first.
fn reads_differently(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    let mut in_class = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'[' if !in_class => {
                in_class = true;
                // A `]` right after the bracket (or its `^`) is a member.
                if bytes.get(i + 1) == Some(&b'^') {
                    i += 1;
                }
                if bytes.get(i + 1) == Some(&b']') {
                    i += 1;
                }
            }
            b'[' if bytes.get(i + 1) == Some(&b':') => match pattern[i + 2..].find(":]") {
                Some(end) => i += 2 + end + 1,
                None => return true,
            },
            b'[' => return true,
            b']' => in_class = false,
            b'(' if !in_class && sets_verbose(&bytes[i + 1..]) => return true,
            b'&' | b'-' | b'~' if in_class && bytes.get(i + 1) == Some(&bytes[i]) => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Whether what follows a `(` is a group of flags with `x` among them
/// (`?x)`, `?i-x:`; turned off counts too, which only leaves the
/// expression undecided).
fn sets_verbose(after_parenthesis: &[u8]) -> bool {
    let Some(flags) = after_parenthesis.strip_prefix(b"?") else { return false };
    let end = flags.iter().position(|b| !(b.is_ascii_alphabetic() || matches!(b, b'-' | b'^'))).unwrap_or(flags.len());
    matches!(flags.get(end), Some(b')' | b':')) && flags[..end].contains(&b'x')
}

/// Whether some string of ASCII letters and digits may match `hir`: an
/// over-approximation, with every assertion taken as satisfied.
fn can_be_plain(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => true,
        HirKind::Literal(literal) => literal.0.iter().all(u8::is_ascii_alphanumeric),
        HirKind::Class(Class::Bytes(class)) => {
            class.ranges().iter().any(|r| (r.start()..=r.end()).any(|b| b.is_ascii_alphanumeric()))
        }
        HirKind::Class(Class::Unicode(class)) => class
            .ranges()
            .iter()
            .any(|r| ('0'..='z').any(|c| c.is_ascii_alphanumeric() && r.start() <= c && c <= r.end())),
        HirKind::Repetition(repetition) => repetition.min == 0 || can_be_plain(&repetition.sub),
        HirKind::Capture(capture) => can_be_plain(&capture.sub),
        HirKind::Concat(parts) => parts.iter().all(can_be_plain),
        HirKind::Alternation(parts) => parts.iter().any(can_be_plain),
    }
}

#[cfg(test)]
mod tests {
    use super::never_matches_plain;
    use crate::rx::Rx;
    use crate::test_support::eval;
    use crate::{Operator, Param};

    #[test]
    fn what_an_expression_needs() {
        for needs_more in [
            r"<script",
            r"(?i)union\s+select",
            r"^\d+\.\d+$",
            r"(?:;|\|)\s*(?:ls|cat)\b",
            r"a[^a-zA-Z0-9]b",
            r"a++-", // read as `(?:a+)+-`, which matches no less
            r"(?i)(?:a|b)+=",
            r#"[\x5c'"]+"#,
            r"[[:punct:]]x",
            r"x{2,3}-",
        ] {
            assert!(never_matches_plain(needs_more.as_bytes()), "{needs_more}");
        }
        for may_match in [
            r"",
            r"abc",
            r"(?i)select",
            r"^\w+$",
            r"a.c",
            r"a\s*b",
            r"(?:<|x)y",
            r"[^<]",
            r"a[^a-z0-9]b",
            r"a\b",
            r"x?",
            r"\x41",
        ] {
            assert!(!never_matches_plain(may_match.as_bytes()), "{may_match}");
        }
    }

    /// What `regex-syntax` does not accept, or reads as less than PCRE2
    /// does, is not decided here.
    #[test]
    fn expressions_that_are_not_decided() {
        for undecided in [
            r"a(?=<)",       // a look-ahead
            r"(a)-\1",       // a back reference
            r"[a[b]]-",      // to PCRE2: `[a[b]`, `]`, `-`
            r"[a-z&&[^b]]-", // to PCRE2: a class with `&`, then `]-`
            r"[a--b]<",
            r"\p{L}-",
            "caf\u{e9}-",
            r"a{,2}-",
            r"(?x)^[ -~]+$", // to PCRE2 the class has the space; verbose mode skips it for `regex-syntax`
            r"(?ix) [ -~] <", // (which would read `[-~]`, no letter or digit)
            r"a(?x: [ -~])<",
        ] {
            assert!(!never_matches_plain(undecided.as_bytes()), "{undecided}");
        }
        assert!(!never_matches_plain(b"\xff-"));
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

    /// PCRE2 agrees: an expression said not to match a plain value does
    /// not match the plain strings made of its own letters and digits.
    fn check(pattern: &str) -> bool {
        if !never_matches_plain(pattern.as_bytes()) {
            return false;
        }
        let Ok(op) = Rx::new(Param::from_text(pattern)) else { return false };
        assert!(op.never_matches_plain());
        for value in candidates(pattern) {
            assert!(!eval(&op, &value), "{pattern} matches {:?}", String::from_utf8_lossy(&value));
        }
        true
    }

    #[test]
    fn pcre2_agrees_on_generated_expressions() {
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
            "'",
            "\"",
            "/",
            "%",
            "&",
        ];
        let mut state = 0x9e3779b97f4a7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let (mut decided, mut tried) = (0, 0);
        for _ in 0..200_000 {
            let pattern: String =
                (0..1 + next() % 8).map(|_| pieces[(next() % pieces.len() as u64) as usize]).collect();
            tried += 1;
            decided += u32::from(check(&pattern));
        }
        // The test means something: many of the expressions are decided.
        assert!(decided > tried / 20, "{decided} of {tried}");
    }

    /// The expressions of an OWASP CRS checkout (`CRS_DIR`), when there is
    /// one.
    #[test]
    fn pcre2_agrees_on_the_crs() {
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
        assert!(decided > all / 2, "{decided} of {all}");
    }
}
