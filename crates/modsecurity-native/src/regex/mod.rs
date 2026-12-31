//! Regular expressions, used by `@rx`, `@rxGlobal`, regular expression
//! variable keys (`ARGS:/^id/`) and other parts of the engine.
//!
//! They are PCRE2's, which SecLang rules are written for. A build without
//! the feature `pcre2` has the Rust crate `fancy-regex` in its place, and
//! no C library for them (for WebAssembly): `docs/building.md` says what
//! differs.

mod limits;
#[cfg(feature = "pcre2")]
mod pcre2;
#[cfg(feature = "pcre2")]
pub use pcre2::{Regex, Subject};
// Not used then: Cargo cannot say that a dependency is for the builds
// without a feature.
#[cfg(feature = "pcre2")]
use fancy_regex as _;

#[cfg(not(feature = "pcre2"))]
mod rust;
#[cfg(not(feature = "pcre2"))]
pub use rust::{Regex, Subject};

pub use limits::{Budget, Limits};

/// Why a search failed (neither a match nor a mismatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchError {
    /// It hit the match limit (`SecPcreMatchLimit`).
    MatchLimit,
    /// The time for the searches is used up ([`Limits::time`]).
    TimeLimit,
    /// Any other PCRE2 error.
    Other,
}

/// A pattern that does not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError {
    /// The pattern, as text (invalid UTF-8 replaced).
    pub pattern: String,
    /// What the engine says of it (empty: nothing).
    pub reason: String,
}

/// The message of a rule or setting whose pattern does not compile.
impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid regular expression: {}", self.pattern)?;
        if self.reason.is_empty() { Ok(()) } else { write!(f, " ({})", self.reason) }
    }
}

/// Whether a pattern ignores case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    Sensitive,
    Insensitive,
}

/// Where `^` and `$` match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lines {
    /// At line breaks too (`PCRE2_MULTILINE`).
    Multi,
    /// `^` at the start and `$` at the very end only
    /// (`PCRE2_DOLLAR_ENDONLY`).
    EndOnly,
}

/// A capture group of a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capture {
    /// E.g. 0 = full match; 6 = capture group 6.
    pub group: usize,
    /// Offset of the match within the analyzed string.
    pub offset: usize,
    pub length: usize,
}

impl Capture {
    pub fn new(group: usize, offset: usize, length: usize) -> Self {
        Capture { group, offset, length }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every match is found once, an empty one too, and the search goes on
    /// after it. (An empty match further on than where the search started
    /// was found again from every offset before it: `$` on a subject of n
    /// bytes was n searches of the whole subject and n matches.)
    #[test]
    fn global_matches_once() {
        let all = |pattern: &str, subject: &[u8]| {
            let mut found = Vec::new();
            Regex::new(pattern).unwrap().search_all(subject, &mut found, Limits::default()).unwrap();
            found.iter().map(|capture| (capture.offset, capture.length)).collect::<Vec<_>>()
        };
        assert_eq!(all("(?=b)", b"aab"), [(2, 0)]);
        assert_eq!(all("$", b"abc"), [(3, 0)]);
        assert_eq!(all(r"\s*$", b"ab  "), [(2, 2), (4, 0)]);
        assert_eq!(all("b*", b"aab"), [(0, 0), (1, 0), (2, 1), (3, 0)]);
        assert_eq!(all(r"\b", b"ab cd"), [(0, 0), (2, 0), (3, 0), (5, 0)]);
        #[cfg(feature = "pcre2")]
        assert_eq!(all("(?m)^", b"a\nb\n"), [(0, 0), (2, 0)]);
        assert_eq!(all("x*", b""), [(0, 0)]);
        assert_eq!(all("(a)|$", b"ba"), [(1, 1), (1, 1), (2, 0)]);
        // `\\K`: a match that is empty after it, one that ends where the
        // search started, and one that starts after its end. (The first
        // never ended; the other two went round without end.)
        assert_eq!(all(r"id=\K\d*", b"/?id="), [(5, 0)]);
        #[cfg(feature = "pcre2")]
        assert_eq!(all(r"(?=x)|xab\K", b"xab"), [(0, 0), (3, 0)]);
        #[cfg(feature = "pcre2")]
        {
            assert!(all(r"(?<=(?&k))(?(DEFINE)(?<k>\Ka))", b"aaa").len() <= 8);
            // The first match of such a pattern is an empty one.
            let mut one = Vec::new();
            Regex::new(r"(?=(?1))a|(ab\K)").unwrap().search_first(b"abc", &mut one, Limits::default()).unwrap();
            assert!(one.first().is_none_or(|whole| whole.length == 0), "{one:?}");
        }
        let start = std::time::Instant::now();
        assert_eq!(all("$", &vec![b'a'; 1 << 20]), [(1 << 20, 0)]);
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
    }

    /// A NUL byte in a pattern is a byte to match: the pattern is compiled
    /// with its length, not up to its first NUL.
    #[test]
    fn nul_byte_in_a_pattern() {
        let r = Regex::new("a\0b").unwrap();
        assert!(r.is_match(b"xa\0bx"));
        assert!(!r.is_match(b"a"));
    }

    #[test]
    fn empty_subject() {
        assert!(Regex::new("^$").unwrap().is_match(b""));
        assert!(!Regex::new("a").unwrap().is_match(&Vec::new()));
        let mut c = Vec::new();
        assert_eq!(Regex::new("x*").unwrap().search_all(b"", &mut c, Limits::default()), Ok(()));
    }

    #[test]
    fn invalid_pattern() {
        let error = Regex::new("(").unwrap_err().to_string();
        assert!(error.starts_with("Invalid regular expression: ("), "{error}");
        assert_eq!(Regex::compile(b"(", Case::Insensitive, Lines::EndOnly).unwrap_err().pattern, "(");
    }

    #[test]
    fn options() {
        let compile = |p: &str, case, lines| Regex::compile(p.as_bytes(), case, lines).unwrap();
        assert!(compile("^b$", Case::Sensitive, Lines::Multi).is_match(b"a\nb\nc"));
        assert!(!compile("^b$", Case::Sensitive, Lines::EndOnly).is_match(b"a\nb\nc"));
        assert!(!compile("a$", Case::Sensitive, Lines::EndOnly).is_match(b"a\n"));
        assert!(compile("A", Case::Insensitive, Lines::Multi).is_match(b"a"));
        assert!(!compile("A", Case::Sensitive, Lines::Multi).is_match(b"a"));
        // `.` matches newlines; an empty pattern is `.*`.
        assert!(compile("a.b", Case::Sensitive, Lines::Multi).is_match(b"a\nb"));
        assert_eq!(compile("", Case::Sensitive, Lines::Multi).pattern(), ".*");
    }
}
