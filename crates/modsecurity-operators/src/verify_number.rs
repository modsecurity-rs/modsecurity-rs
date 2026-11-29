//! `@verifySSN`, `@verifyCPF` and `@verifySVNR`: the first number the
//! parameter's expression finds whose digits pass the check of its kind
//! (see [`first_verified_in_a_suffix`](crate::candidates)).

use crate::{Context, Operator, Param};
use modsecurity_native::regex::Regex;

/// The kind of number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A US social security number ([`crate::verify_ssn`]).
    Ssn,
    /// A Brazilian CPF ([`crate::verify_cpf`]).
    Cpf,
    /// An Austrian social security number ([`crate::verify_svnr`]).
    Svnr,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Ssn => "VerifySSN",
            Kind::Cpf => "VerifyCPF",
            Kind::Svnr => "VerifySVNR",
        }
    }

    /// Whether the digits of `number` are a number of this kind.
    pub fn is_valid(self, number: &[u8]) -> bool {
        match self {
            Kind::Ssn => crate::verify_ssn::is_valid(number),
            Kind::Cpf => crate::verify_cpf::is_valid(number),
            Kind::Svnr => crate::verify_svnr::is_valid(number),
        }
    }
}

#[derive(Debug)]
pub struct VerifyNumber {
    kind: Kind,
    param: Param,
    re: Regex,
}

impl VerifyNumber {
    /// Compiles the expression of `param`; a pattern that does not
    /// compile is an error.
    pub fn new(kind: Kind, param: Param) -> Result<Self, String> {
        let re = crate::candidates::compile(&param)?;
        Ok(VerifyNumber { kind, param, re })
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
        if self.param.literal.is_empty() {
            return false;
        }
        let Some((offset, number)) =
            crate::candidates::first_verified_in_a_suffix(&self.re, input, |m| self.kind.is_valid(m))
        else {
            return false;
        };
        cx.offset(offset, number.len());
        if cx.captures() {
            crate::ms_dbg!(cx, 7, "Added {} match TX.0: {}", self.kind.name(), String::from_utf8_lossy(&number));
            cx.set_capture(b"0", number);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pattern that does not compile is a configuration error.
    #[test]
    fn invalid_pattern() {
        for kind in [Kind::Ssn, Kind::Cpf, Kind::Svnr] {
            assert_eq!(VerifyNumber::new(kind, Param::from_text("(")).unwrap_err(), "Invalid regular expression: (");
        }
    }

    #[test]
    fn finds_a_valid_number() {
        let op = VerifyNumber::new(Kind::Svnr, Param::from_text(r"\d{4} ?\d{6}")).unwrap();
        assert_eq!(op.name(), "VerifySVNR");
        assert!(!crate::test_support::eval(&op, b"svnr: 8888888888"));
        assert!(crate::test_support::eval(&op, b"svnr: 1237 010180"));
    }
}
