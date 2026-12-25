//! The operators that compare the input with the text of their parameter:
//! `@beginsWith`, `@contains`, `@containsWord`, `@endsWith`, `@streq`,
//! `@strmatch` and `@within`.

use memchr::memmem::Finder;

use crate::{Context, Operator, Param};

/// Which comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextMatch {
    /// The input starts with the parameter.
    BeginsWith,
    /// The parameter occurs anywhere in the input.
    Contains,
    /// The parameter occurs in the input as a whole word, not next to an
    /// ASCII letter.
    ContainsWord,
    /// The input ends with the parameter.
    EndsWith,
    /// The input equals the parameter.
    StrEq,
    /// The parameter occurs anywhere in the input (no offset is recorded).
    StrMatch,
    /// The input occurs in the parameter (an empty input always matches).
    Within,
}

#[derive(Debug)]
pub struct Text {
    kind: TextMatch,
    param: Param,
    needle: Needle,
}

impl Text {
    pub fn new(kind: TextMatch, param: Param) -> Self {
        let needle = Needle::new(&param);
        // The match message shows the expanded parameter of these.
        let expanded = matches!(kind, TextMatch::EndsWith | TextMatch::StrMatch | TextMatch::Within);
        let param = if expanded { param.expanded_in_message() } else { param };
        Text { kind, param, needle }
    }
}

impl Operator for Text {
    fn name(&self) -> &'static str {
        match self.kind {
            TextMatch::BeginsWith => "BeginsWith",
            TextMatch::Contains => "Contains",
            TextMatch::ContainsWord => "ContainsWord",
            TextMatch::EndsWith => "EndsWith",
            TextMatch::StrEq => "StrEq",
            TextMatch::StrMatch => "StrMatch",
            TextMatch::Within => "Within",
        }
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        let p = cx.expand(&self.param);
        // Where the match is in the input, when it is recorded.
        let found = match self.kind {
            TextMatch::BeginsWith => input.starts_with(&p).then_some((0, p.len())),
            TextMatch::Contains => self.needle.find(&p, input).map(|at| (at, p.len())),
            TextMatch::ContainsWord => {
                if p.is_empty() || input == &*p {
                    return true;
                }
                contains_word(&self.needle, &p, input).map(|at| (at, p.len()))
            }
            TextMatch::EndsWith => input.ends_with(&p).then(|| (input.len() - p.len(), p.len())),
            TextMatch::StrEq => return *p == *input,
            TextMatch::StrMatch => return self.needle.find(&p, input).is_some(),
            TextMatch::Within => {
                if input.is_empty() {
                    return true;
                }
                modsecurity_codec::search::find(&p, input).map(|at| (at, input.len()))
            }
        };
        if let Some((at, len)) = found {
            cx.record_match(at, len);
        }
        found.is_some()
    }
}

/// Where `word` is first in `input` with no ASCII letter on either side.
fn contains_word(needle: &Needle, word: &[u8], input: &[u8]) -> Option<usize> {
    // Whether a word can end at `neighbour`, the byte next to it: the end
    // of the input, or a byte that is not an ASCII letter.
    let borders_word = |neighbour: Option<&u8>| neighbour.is_none_or(|b| !b.is_ascii_alphabetic());
    let mut pos = needle.find(word, input);
    while let Some(at) = pos {
        let before = at.checked_sub(1).and_then(|i| input.get(i));
        if borders_word(before) && borders_word(input.get(at + word.len())) {
            return Some(at);
        }
        pos = needle.find_from(word, input, at + 1);
    }
    None
}

/// A searcher for the text of a parameter, built once for a parameter
/// without macros (one with macros is searched for as expanded for each
/// transaction).
#[derive(Debug)]
struct Needle(Option<Finder<'static>>);

impl Needle {
    fn new(param: &Param) -> Self {
        Needle((!param.has_macros()).then(|| Finder::new(&param.literal).into_owned()))
    }

    /// The position of the first `text` in `input` at or after `from`;
    /// `text` is the parameter as the context gives it (its literal when
    /// it has no macros).
    fn find_from(&self, text: &[u8], input: &[u8], from: usize) -> Option<usize> {
        match &self.0 {
            Some(finder) => finder.find(input.get(from..)?).map(|p| p + from),
            None => modsecurity_codec::search::find_from(input, text, from),
        }
    }

    /// The position of the first `text` in `input`.
    fn find(&self, text: &[u8], input: &[u8]) -> Option<usize> {
        self.find_from(text, input, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needle_with_and_without_macros() {
        for param in [Param::from_text("ab"), Param::new(b"ab".to_vec(), true)] {
            let needle = Needle::new(&param);
            assert_eq!(needle.find(b"ab", b"xxabab"), Some(2));
            assert_eq!(needle.find_from(b"ab", b"xxabab", 3), Some(4));
            assert_eq!(needle.find_from(b"ab", b"xxabab", 7), None);
        }
        let empty = Needle::new(&Param::from_text(""));
        assert_eq!(empty.find_from(b"", b"abc", 3), Some(3));
    }
}
