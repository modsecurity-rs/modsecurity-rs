//! The crate `fancy-regex` in the place of PCRE2.
//!
//! It gives what it can to the `regex` engine, which has no backtracking,
//! and backtracks for lookarounds, backreferences and possessive or
//! atomic groups. It is not PCRE2, and is not made to be: `docs/building.md`
//! says what a writer of rules has to know. [`translate`] writes anew only
//! what OWASP CRS and the test suites need.

use super::{Budget, Capture, Case, CompileError, Limits, Lines, MatchError};
use fancy_regex::{BytesMode, Error, RuntimeError};

/// How often a search may backtrack before it fails: PCRE2's own default.
const BACKTRACK_LIMIT: usize = 10_000_000;

/// The most memory a compiled pattern may take. The patterns of OWASP CRS
/// need more than the crate's default of 10 MB.
const SIZE_LIMIT: usize = 200 << 20;

/// The bytes a search reads. Build it once for all the searches of the
/// same bytes.
pub struct Subject<'a>(&'a [u8]);

impl<'a> Subject<'a> {
    pub fn new(s: &'a [u8]) -> Self {
        Subject(s)
    }
}

/// A compiled pattern.
#[derive(Debug)]
pub struct Regex {
    pattern: String,
    re: fancy_regex::Regex,
}

impl Regex {
    /// The pattern as written, as text (`.*` for an empty one).
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Compiles `pattern` (`.*` when empty); `.` always matches newlines.
    pub fn compile(pattern: &[u8], case: Case, lines: Lines) -> Result<Regex, CompileError> {
        let bytes = if pattern.is_empty() { b".*" } else { pattern };
        let pattern = String::from_utf8_lossy(bytes).into_owned();
        let built = fancy_regex::RegexBuilder::new(&translate(bytes))
            .bytes_mode(BytesMode::Ascii)
            .unicode_mode(false)
            .dot_matches_new_line(true)
            .case_insensitive(case == Case::Insensitive)
            .multi_line(lines == Lines::Multi)
            .backtrack_limit(BACKTRACK_LIMIT)
            .delegate_size_limit(SIZE_LIMIT)
            .build();
        match built {
            Ok(re) => Ok(Regex { pattern, re }),
            Err(e) => Err(CompileError { pattern, reason: e.to_string() }),
        }
    }

    /// Compiles `pattern`, case sensitive, in multi-line mode.
    pub fn new(pattern: &str) -> Result<Regex, CompileError> {
        Self::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi)
    }

    /// Whether no value of ASCII letters and digits only is known to
    /// match: the crate does not tell.
    pub fn never_matches_plain(&self) -> bool {
        false
    }

    /// Whether the subject is read as UTF-8: never, it is bytes.
    pub fn is_utf(&self) -> bool {
        false
    }

    /// Whether `s` matches (a failed search does not).
    pub fn is_match(&self, s: &[u8]) -> bool {
        self.re.is_match(s).unwrap_or(false)
    }

    /// Appends the groups of the first match in `s` to `captures` (group 0
    /// is the whole match).
    pub fn search_first(&self, s: &[u8], captures: &mut Vec<Capture>, limits: Limits<'_>) -> Result<(), MatchError> {
        self.search_from(&Subject::new(s), 0, captures, limits)
    }

    /// Appends the groups of the first match that starts at or after
    /// `offset` to `captures` (none when there is no match).
    pub fn search_from(
        &self,
        s: &Subject<'_>,
        offset: usize,
        captures: &mut Vec<Capture>,
        limits: Limits<'_>,
    ) -> Result<(), MatchError> {
        if let Some(found) = self.captures(s.0, offset, limits.time)? {
            push_groups(&found, captures);
        }
        Ok(())
    }

    /// Appends the groups of every match in `s` to `captures`, numbered
    /// across matches.
    pub fn search_all(&self, s: &[u8], captures: &mut Vec<Capture>, limits: Limits<'_>) -> Result<(), MatchError> {
        let mut from = 0;
        while from <= s.len()
            && let Some(found) = self.captures(s, from, limits.time)?
        {
            push_groups(&found, captures);
            let (start, end) = found.get(0).map_or((from, from), |whole| (whole.start(), whole.end()));
            // `\K` in a lookbehind can end a match before `from`.
            from = if start < end && end > from { end } else { end.max(from) + 1 };
        }
        Ok(())
    }
}

impl Regex {
    /// The groups of the first match that starts at or after `offset`. The
    /// crate cannot be stopped: `time` decides whether the search starts.
    fn captures<'s>(
        &self,
        s: &'s [u8],
        offset: usize,
        time: Option<&Budget>,
    ) -> Result<Option<fancy_regex::Captures<'s, [u8]>>, MatchError> {
        let search = || self.re.captures_from_pos(s, offset);
        match time {
            Some(time) => time.run(search)?.0,
            None => search(),
        }
        .map_err(search_error)
    }
}

/// Appends the groups that took part in a match, numbered from the length
/// of `captures`.
fn push_groups(found: &fancy_regex::Captures<'_, [u8]>, captures: &mut Vec<Capture>) {
    let first = captures.len();
    for (group, part) in found.iter().enumerate() {
        if let Some(part) = part {
            captures.push(Capture::new(first + group, part.start(), part.end().saturating_sub(part.start())));
        }
    }
}

fn search_error(error: Error) -> MatchError {
    match error {
        Error::RuntimeError(RuntimeError::BacktrackLimitExceeded) => MatchError::MatchLimit,
        _ => MatchError::Other,
    }
}

/// `pattern` in the syntax of the crate: what OWASP CRS and the test
/// suites write and the crate reads otherwise than PCRE2 is written
/// another way. It does not check the pattern: the crate does.
fn translate(pattern: &[u8]) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut in_class = false;
    let mut rest = pattern;
    while let [byte, after @ ..] = rest {
        rest = after;
        match (byte, after) {
            // The crate takes characters in a class, and not bytes.
            (0x80.., _) => push_byte(&mut out, *byte),
            // Text up to `\E`.
            (b'\\', [b'Q', after @ ..]) if !in_class => {
                let end = after.windows(2).position(|w| w == br"\E");
                let text = &after[..end.unwrap_or(after.len())];
                text.iter().for_each(|byte| push_byte(&mut out, *byte));
                rest = end.map_or(&[], |end| &after[end + 2..]);
            }
            // The edges of a word in the crate.
            (b'\\', [edge @ (b'<' | b'>'), after @ ..]) => {
                rest = after;
                out.push(char::from(*edge));
            }
            // Such a byte needs no backslash.
            (b'\\', [0x80..=0xff, ..]) => {}
            (b'\\', [escaped, after @ ..]) => {
                rest = after;
                out.extend(['\\', char::from(*escaped)]);
            }
            (b'[', _) if !in_class => {
                in_class = true;
                out.push('[');
                if let [b'^', after @ ..] = rest {
                    rest = after;
                    out.push('^');
                }
                // The first character of a class is one of its bytes.
                if let [b']', after @ ..] = rest {
                    rest = after;
                    out += r"\]";
                }
            }
            (b']', _) => {
                in_class = false;
                out.push(']');
            }
            // `[:alpha:]`.
            (b'[', [b':', name @ ..]) if let Some(end) = name.windows(2).position(|w| w == b":]") => {
                rest = &name[end + 2..];
                out.push_str("[:");
                out.extend(name[..end + 2].iter().map(|b| char::from(*b)));
            }
            // A class in a class, `&&` and `~~` in the crate.
            (b'[' | b'&' | b'~', _) if in_class => out.extend(['\\', char::from(*byte)]),
            _ => out.push(char::from(*byte)),
        }
    }
    out
}

fn push_byte(out: &mut String, byte: u8) {
    *out += &format!(r"\x{byte:02x}");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where a match starts, and its length.
    type Found = Option<(usize, usize)>;

    /// What the first match of `pattern` in `subject` is.
    fn find(pattern: &str, subject: &[u8]) -> Found {
        let mut captures = Vec::new();
        let re = Regex::new(pattern).unwrap_or_else(|e| panic!("{e}"));
        re.search_first(subject, &mut captures, Limits::default()).unwrap();
        captures.first().map(|whole| (whole.offset, whole.length))
    }

    /// The syntax that is written another way for the crate, with the
    /// answers of PCRE2.
    #[test]
    fn the_meaning_of_pcre2() {
        let table: &[(&str, &[u8], Found)] = &[
            // Bytes that are not ASCII, in a class too.
            ("[é]", b"\xa9", Some((0, 1))),
            ("é+", b"\xc3\xa9\xa9", Some((0, 3))),
            (r"\xe9", b"a\xe9", Some((1, 1))),
            (r"\é", b"\xc3\xa9", Some((0, 2))),
            // Operators of the classes of the crate are bytes.
            ("[a&&b]+", b"x&ab", Some((1, 3))),
            ("[a~~b]", b"~", Some((0, 1))),
            ("[a[b]+", b"[ab", Some((0, 3))),
            ("[[a]b]", b"[b]", Some((0, 3))),
            ("[]a]+", b"a]", Some((0, 2))),
            ("[^]a]", b"]ab", Some((2, 1))),
            // The named sets, and what only looks like one.
            ("[[:digit:]a]+", b"x1a:", Some((1, 2))),
            ("[[:]]", b":]", Some((0, 2))),
            // Escapes.
            (r"\<a\>", b"a <a>", Some((2, 3))),
            (r"\Q[a.\Eb", b"[a.b", Some((0, 4))),
            (r"\Q(", b"(", Some((0, 1))),
            // Braces that repeat nothing.
            ("a{x", b"a{x", Some((0, 3))),
            // What the crate knows itself.
            ("a++b", b"aab", Some((0, 3))),
            ("a++a", b"aaa", None),
            (r"(?<!a)b(?=c)", b"ab bc", Some((3, 1))),
            (r"(a|b)\1", b"abb", Some((1, 2))),
        ];
        for &(pattern, subject, expected) in table {
            assert_eq!(find(pattern, subject), expected, "{pattern} in {:?}", String::from_utf8_lossy(subject));
        }
    }

    /// What it does not know is an error that says why, not a pattern with
    /// another meaning.
    #[test]
    fn what_it_does_not_know() {
        for pattern in [r"\cA", r"\012", "(?|a|b)", "a(*COMMIT)b", "(*UTF)a", r"(?&n)(?<n>a)"] {
            let error = Regex::new(pattern).expect_err(pattern);
            assert!(!error.reason.is_empty(), "{pattern}");
        }
    }

    /// A search that backtracks too often fails with the limit.
    #[test]
    fn the_backtrack_limit() {
        let re = Regex::new(r"^(?:(a|aa)\1?)+$").unwrap();
        let subject = [&[b'a'; 40][..], b"!"].concat();
        let searched = re.search_first(&subject, &mut Vec::new(), Limits::default());
        assert_eq!(searched, Err(MatchError::MatchLimit));
    }
}
