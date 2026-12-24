//! `@verifyCC`, `@verifySSN`, `@verifyCPF` and `@verifySVNR`: the first
//! number the parameter's expression finds whose digits pass the check of
//! its kind (see [`Candidates`]).

use crate::candidates::{Candidates, Parts};
use crate::{Context, Operator, Param};

/// Which number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Number {
    /// A credit card number ([`crate::verify_cc`]).
    Cc,
    /// A US social security number ([`crate::verify_ssn`]).
    Ssn,
    /// A Brazilian CPF ([`crate::verify_cpf`]).
    Cpf,
    /// An Austrian social security number ([`crate::verify_svnr`]).
    Svnr,
}

impl Number {
    fn name(self) -> &'static str {
        match self {
            Number::Cc => "VerifyCC",
            Number::Ssn => "VerifySSN",
            Number::Cpf => "VerifyCPF",
            Number::Svnr => "VerifySVNR",
        }
    }

    /// The operator as a rule writes it (the debug log names it so when
    /// a search fails).
    fn operator(self) -> &'static str {
        match self {
            Number::Cc => "verifyCC",
            Number::Ssn => "verifySSN",
            Number::Cpf => "verifyCPF",
            Number::Svnr => "verifySVNR",
        }
    }

    /// Whether the digits of `number` are a number of this kind.
    pub fn is_valid(self, number: &[u8]) -> bool {
        match self {
            Number::Cc => crate::verify_cc::is_valid(number),
            Number::Ssn => crate::verify_ssn::is_valid(number),
            Number::Cpf => crate::verify_cpf::is_valid(number),
            Number::Svnr => crate::verify_svnr::is_valid(number),
        }
    }
}

/// The digits of `number`; any other byte is a separator.
pub(crate) fn digits(number: &[u8]) -> impl DoubleEndedIterator<Item = u32> {
    number.iter().filter_map(|&c| char::from(c).to_digit(10))
}

#[derive(Debug)]
pub struct VerifyNumber {
    kind: Number,
    param: Param,
    candidates: Candidates,
}

impl VerifyNumber {
    /// Compiles the expression of `param`; a pattern that does not
    /// compile is an error.
    pub fn new(kind: Number, param: Param) -> Result<Self, String> {
        let parts = if kind == Number::Cc { Parts::Match } else { Parts::MatchAndGroups };
        let candidates = Candidates::new(&param, parts)?;
        Ok(VerifyNumber { kind, param, candidates })
    }

    /// Whether `input` has a number of the kind; `None` when the search
    /// failed (it hit the match limit), which is neither a match nor a
    /// mismatch.
    fn try_match(&self, cx: &mut dyn Context, input: &[u8]) -> Option<bool> {
        if self.kind != Number::Cc && self.param.literal.is_empty() {
            return Some(false);
        }
        let found = self.candidates.first_verified(input, cx.pcre_match_limit(), |m| self.kind.is_valid(m));
        let (offset, number) = match found {
            Ok(Some(found)) => found,
            Ok(None) => return Some(false),
            Err(e) => {
                let pattern = String::from_utf8_lossy(&self.param.literal);
                cx.regex_search_error(&pattern, e, self.kind.operator());
                return None;
            }
        };
        cx.offset(offset, number.len());
        if cx.captures() {
            crate::ms_dbg!(cx, 7, "Added {} match TX.0: {}", self.kind.name(), String::from_utf8_lossy(number));
            cx.set_capture(0, number);
        }
        Some(true)
    }
}

impl Operator for VerifyNumber {
    fn name(&self) -> &'static str {
        self.kind.name()
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        self.try_match(cx, input).unwrap_or(false)
    }

    /// A failed search does not match, negated or not, as in `@rx`.
    fn evaluate_negatable(&self, negated: bool, cx: &mut dyn Context, input: &[u8]) -> bool {
        self.try_match(cx, input).is_some_and(|matched| matched != negated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pattern that does not compile is a configuration error.
    #[test]
    fn invalid_pattern() {
        for kind in [Number::Cc, Number::Ssn, Number::Cpf, Number::Svnr] {
            let error = VerifyNumber::new(kind, Param::from_text("(")).unwrap_err();
            assert!(error.starts_with("Invalid regular expression: ("), "{error}");
        }
    }

    /// Where the number was found, if one was.
    fn found(op: &VerifyNumber, input: &[u8]) -> Option<(usize, usize)> {
        let mut cx = crate::tests::TestContext::default();
        op.evaluate(&mut cx, input).then(|| cx.offsets[0])
    }

    /// The expression is searched in the value as `@verifyCC` searches it:
    /// a number in the middle of the value is found where it is; an
    /// expression anchored at a line start finds one at the start of a
    /// line, not in the middle of other text. (Each suffix of the value
    /// was searched as a value of its own, so `^` held anywhere.)
    #[test]
    fn searched_as_verify_cc_searches() {
        let ssn = VerifyNumber::new(Number::Ssn, Param::from_text(r"\d{3}-?\d{2}-?\d{4}")).unwrap();
        assert_eq!(found(&ssn, b"ssn: 123-45-6789 or 078-05-1120."), Some((20, 11)));
        let anchored = VerifyNumber::new(Number::Ssn, Param::from_text(r"^\d{3}-\d{2}-\d{4}$")).unwrap();
        assert_eq!(found(&anchored, b"078-05-1120"), Some((0, 11)));
        assert_eq!(found(&anchored, b"ssn\n078-05-1120"), Some((4, 11)));
        assert_eq!(found(&anchored, b"ssn: 078-05-1120"), None);
    }

    /// The search is linear in the value: a megabyte of digits with no
    /// valid number takes one pass. (It was one search per byte, over
    /// the rest of the value.)
    #[test]
    fn a_long_value_is_searched_once() {
        let ssn = VerifyNumber::new(Number::Ssn, Param::from_text(r"\d{3}-?\d{2}-?\d{4}")).unwrap();
        let value = b"111-11-1111 ".repeat(1 << 16);
        let start = std::time::Instant::now();
        assert_eq!(found(&ssn, &value), None);
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
    }
}
