//! `@eq`, `@gt`, `@ge`, `@lt` and `@le`: compare the input with the
//! parameter, each read as the integer it starts with (0 when it starts
//! with none).

use crate::{Context, Operator, Param};
use modsecurity_codec::integer::leading_integer;

/// Which comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
}

impl Comparison {
    fn holds(self, input: i64, param: i64) -> bool {
        match self {
            Comparison::Eq => input == param,
            Comparison::Gt => input > param,
            Comparison::Ge => input >= param,
            Comparison::Lt => input < param,
            Comparison::Le => input <= param,
        }
    }
}

#[derive(Debug)]
pub struct Compare {
    comparison: Comparison,
    param: Param,
}

impl Compare {
    pub fn new(comparison: Comparison, param: Param) -> Self {
        // The match message shows the expanded parameter, except for `@eq`.
        let param = if comparison == Comparison::Eq { param } else { param.expanded_in_message() };
        Compare { comparison, param }
    }
}

impl Operator for Compare {
    fn name(&self) -> &'static str {
        match self.comparison {
            Comparison::Eq => "Eq",
            Comparison::Gt => "Gt",
            Comparison::Ge => "Ge",
            Comparison::Lt => "Lt",
            Comparison::Le => "Le",
        }
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        self.comparison.holds(leading_integer(input), leading_integer(&cx.expand(&self.param)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::eval;

    fn compare(comparison: Comparison, param: &str, input: &str) -> bool {
        eval(&Compare::new(comparison, Param::from_text(param)), input.as_bytes())
    }

    /// The numbers are 64 bit integers: `@eq 0` does not match
    /// 99999999999, nor `@eq 3000000000` any small number.
    #[test]
    fn numbers_beyond_the_int_range() {
        let eq = |param: &str, input: &str| compare(Comparison::Eq, param, input);
        assert!(eq("15", "15") && eq("15", " 15abc") && !eq("15", "16"));
        assert!(eq("0", "") && eq("0", "text") && eq("0", "0"));
        assert!(!eq("0", "99999999999"));
        assert!(eq("3000000000", "3000000000"));
        assert!(!eq("3000000000", "text") && !eq("3000000000", "4000000000"));
        assert!(compare(Comparison::Gt, "3000000000", "4000000000"));
    }
}
