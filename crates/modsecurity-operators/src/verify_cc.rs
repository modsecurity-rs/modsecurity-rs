//! The numbers of `@verifyCC`: credit card numbers.

use crate::verify_number::digits;

/// The Luhn (mod 10) check of the digits of `number`: every second one from
/// the end is doubled (a double over 9 counts as the sum of its digits).
pub fn is_valid(number: &[u8]) -> bool {
    let doubled = |d: u32| if d > 4 { 2 * d - 9 } else { 2 * d };
    let sum: u32 = digits(number).rev().enumerate().map(|(i, d)| if i % 2 == 1 { doubled(d) } else { d }).sum();
    digits(number).next().is_some() && sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::eval;
    use crate::verify_number::{Kind, VerifyNumber};
    use crate::{Operator, Param};

    #[test]
    fn luhn() {
        assert!(is_valid(b"4111111111111111"));
        assert!(is_valid(b"4111-1111-1111-1111"));
        assert!(!is_valid(b"4111111111111112"));
        assert!(!is_valid(b"abc"));
        assert!(is_valid(b"0"));
    }

    #[test]
    fn verify_cc() {
        let op = VerifyNumber::new(Kind::Cc, Param::from_text("\\d{13,16}")).unwrap();
        assert!(eval(&op, b"cc: 4111111111111111 x"));
        // Where the number is, as the other `@verify*` operators say.
        let mut cx = crate::test_support::TestContext::default();
        assert!(op.evaluate(&mut cx, b"cc: 4111111111111111 x"));
        assert_eq!(cx.offsets, [(4, 16)]);
        assert!(!eval(&op, b"cc: 4111111111112 x"));
        // An empty expression matches all that is left of the value (the
        // other `@verify*` operators match nothing with it).
        assert!(eval(&VerifyNumber::new(Kind::Cc, Param::from_text("")).unwrap(), b"cc: 4111111111111111"));
        let error = VerifyNumber::new(Kind::Cc, Param::from_text("((")).unwrap_err();
        assert!(error.starts_with("Invalid regular expression: (("), "{error}");
    }
}
