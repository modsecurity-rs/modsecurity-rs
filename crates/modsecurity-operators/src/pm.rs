//! The `@pm` operator: matches when the input contains one of a set of
//! phrases (case insensitive). `@pmFromFile` (`@pmf`) is the same with
//! the phrases read (one per line) from local files or `https://`
//! resources.

use crate::{Context, Operator, Param, Resources};
use modsecurity_codec::ascii::is_space;
use modsecurity_codec::hex;
use modsecurity_codec::split::split_terminator;

/// The text of a `@pm` parameter: without the quotes around it, and with
/// its `|hex|` blocks and its `\:`, `\;`, `\\` and `\"` escapes decoded.
/// One with an invalid sequence is taken as it is written.
pub fn decode_parameter(written: &[u8]) -> Vec<u8> {
    let Some(mut offset) = written.iter().position(|&c| c != b' ' && c != b'\t') else {
        return written.to_vec();
    };

    let mut size = written.len() - offset;
    if size >= 2 && written[offset] == b'"' && written.last() == Some(&b'"') {
        offset += 1;
        size -= 2;
    }

    if size == 0 {
        return written.to_vec();
    }

    let source = &written[offset..offset + size];
    let mut decoded: Vec<u8> = Vec::with_capacity(size);

    // The first digit of a pair in a `|hex|` block, waiting for the second
    // (which may come after the block ends and another starts).
    let mut high: Option<u8> = None;
    let mut in_hex = false;
    let mut escaped = false;

    for &s in source {
        if s == b'|' {
            in_hex = !in_hex;
        } else if !escaped && s == b'\\' {
            escaped = true;
        } else if in_hex {
            let Some(digit) = hex::digit(s) else {
                // Invalid hex character
                return written.to_vec();
            };
            match high.take() {
                Some(high) => decoded.push(high << 4 | digit),
                None => high = Some(digit),
            }
        } else if escaped {
            if matches!(s, b':' | b';' | b'\\' | b'"') {
                decoded.push(s);
            } else {
                // Unsupported escape sequence
                return written.to_vec();
            }
            escaped = false;
        } else {
            decoded.push(s);
        }
    }

    decoded
}

/// The phrase matcher behind `@pm`: an Aho-Corasick automaton (the
/// `aho-corasick` crate). The first match is the one that ends first,
/// matching is ASCII case insensitive, and empty phrases are ignored.
/// Every occurrence is found, and the phrase reported is the one that
/// matched, whole.
#[derive(Debug)]
struct Matcher {
    patterns: Vec<Vec<u8>>,
    ac: aho_corasick::AhoCorasick,
}

impl Matcher {
    /// The matcher of `phrases`.
    pub(crate) fn new<'a>(phrases: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let patterns: Vec<Vec<u8>> = phrases.into_iter().filter(|p| !p.is_empty()).map(<[u8]>::to_vec).collect();
        let ac = aho_corasick::AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(aho_corasick::MatchKind::Standard)
            .build(&patterns)
            .expect("aho-corasick automaton within default size limits");
        Matcher { patterns, ac }
    }

    /// Whether every phrase has a byte that is not an ASCII letter or
    /// digit: a value of letters and digits only has none of them.
    fn never_matches_plain(&self) -> bool {
        self.patterns.iter().all(|p| !p.iter().all(u8::is_ascii_alphanumeric))
    }

    /// Where the first match starts, and its phrase.
    fn find(&self, input: &[u8]) -> Option<(usize, &[u8])> {
        let m = self.ac.find(input)?;
        Some((m.start(), &self.patterns[m.pattern().as_usize()]))
    }
}

#[derive(Debug)]
pub struct Pm {
    name: &'static str,
    param: Param,
    phrases: Matcher,
}

impl Pm {
    pub fn new(param: Param) -> Self {
        // The phrases are the words of the parameter.
        let phrases = Matcher::new(decode_parameter(&param.literal).split(|c| is_space(*c)));
        Pm { name: "Pm", param, phrases }
    }

    /// `@pmFromFile`: reads the phrases of the files and URLs `param`
    /// names; `config_file` is the configuration file of the rule.
    pub fn from_files(param: Param, config_file: &str, resources: &dyn Resources) -> Result<Self, String> {
        let mut contents: Vec<Vec<u8>> = Vec::new();

        for name in split_terminator(&param.literal, b' ') {
            if name.is_empty() {
                continue;
            }
            let name = String::from_utf8_lossy(name).into_owned();

            if name.starts_with("https://") {
                contents.push(resources.download(&name)?);
            } else {
                let lookup = resources.find(&name, config_file);
                // A file that cannot be read completely is not used at all.
                let Ok(content) = resources.read(lookup.path.unwrap_or_default().as_ref()) else {
                    return Err(format!("Failed to open file: '{}'. {}", name, lookup.looked_at));
                };
                contents.push(content);
            }
        }

        let phrases = Matcher::new(contents.iter().flat_map(|content| phrases_of_file(content)));
        Ok(Pm { name: "PmFromFile", param, phrases })
    }
}

/// Whether a line is a comment: empty lines and lines whose first non
/// blank character is `#`.
fn is_comment(s: &[u8]) -> bool {
    if s.is_empty() {
        return true;
    }
    match s.iter().position(|&c| c == b'#') {
        Some(pos) => s[..pos].iter().all(|&c| is_space(c)),
        None => false,
    }
}

/// The phrases of a file: its lines that are not comments.
fn phrases_of_file(content: &[u8]) -> impl Iterator<Item = &[u8]> {
    split_terminator(content, b'\n').filter(|line| !is_comment(line))
}

impl Operator for Pm {
    fn name(&self) -> &'static str {
        self.name
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    /// Searches `input` for the first phrase; a match is recorded with its
    /// position and, with `capture`, stored in `TX.0`.
    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        let Some((start, phrase)) = self.phrases.find(input) else { return false };
        cx.record_match(start, phrase.len());
        if cx.wants_captures() {
            cx.set_capture(0, phrase);
            crate::debug_log!(cx, 7, "Added pm match TX.0: {}", String::from_utf8_lossy(phrase));
        }
        true
    }

    fn never_matches_plain(&self) -> bool {
        self.phrases.never_matches_plain()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pm_content() {
        assert_eq!(decode_parameter(b"abc def"), b"abc def".to_vec());
        assert_eq!(decode_parameter(b"  \"abc\""), b"abc".to_vec());
        assert_eq!(decode_parameter(b"a|4142|c"), b"aABc".to_vec());
        // A pair of digits may be split between two blocks.
        assert_eq!(decode_parameter(b"|4|x|1|"), b"xA".to_vec());
        assert_eq!(decode_parameter(b"a\\:b\\\\"), b"a:b\\".to_vec());
        assert_eq!(decode_parameter(b"a\\nb"), b"a\\nb".to_vec());
        assert_eq!(decode_parameter(b"|zz|"), b"|zz|".to_vec());
        assert_eq!(decode_parameter(b"a|41 42|c"), b"a|41 42|c".to_vec());
        assert_eq!(decode_parameter(b"\"\""), b"\"\"".to_vec());
        assert_eq!(decode_parameter(b"   "), b"   ".to_vec());
    }

    fn matcher_of(patterns: &[&[u8]]) -> Matcher {
        Matcher::new(patterns.iter().copied())
    }

    /// Case insensitive, the first match is the one that ends first, and
    /// empty phrases never match.
    #[test]
    fn matcher() {
        let m = matcher_of(&[b"foo", b"Bar", b""]);
        assert_eq!(m.find(b"xxbARfoo"), Some((2, &b"Bar"[..])));
        assert_eq!(m.find(b"nothing"), None);
        assert_eq!(matcher_of(&[b""]).find(b"abc"), None);
        // "she" and "he" both end at offset 2: the longer one is reported.
        assert_eq!(matcher_of(&[b"he", b"she"]).find(b"she"), Some((0, &b"she"[..])));
    }

    /// Every occurrence is found, and the phrase reported is the one that
    /// matched, whole.
    #[test]
    fn every_occurrence_and_the_whole_phrase() {
        // "B" occurs in the input, after the start of "aaBa".
        assert_eq!(matcher_of(&[b"aaBa", b"B", b"bcbA", b"ccc"]).find(b"AAAb"), Some((3, &b"B"[..])));
        // "bc", not the start of "abcd" that the input has.
        assert_eq!(matcher_of(&[b"abcd", b"bc"]).find(b"abcx"), Some((1, &b"bc"[..])));
        // A phrase with a NUL byte.
        assert_eq!(matcher_of(&[b"a\0b"]).find(b"xa\0b"), Some((1, &b"a\0b"[..])));
        // Bytes that are not ASCII are compared as they are.
        assert_eq!(matcher_of(&[b"\xe9t\xe9"]).find(b"x\xc9t\xe9"), None);
        assert_eq!(matcher_of(&[b"\xe9t\xe9"]).find(b"x\xe9t\xe9"), Some((1, &b"\xe9t\xe9"[..])));
    }

    #[test]
    fn comments() {
        assert!(is_comment(b""));
        assert!(is_comment(b"  # x"));
        assert!(!is_comment(b"a # x"));
        assert!(!is_comment(b"abc"));
    }

    #[test]
    fn missing_file() {
        let param = Param::from_text("/nonexistent/x.txt");
        let e = Pm::from_files(param, "/etc/modsec.conf", &crate::tests::LocalFiles).unwrap_err();
        assert!(e.starts_with("Failed to open file: '/nonexistent/x.txt'. Looking at: "), "{}", e);
    }
}
