//! The check of `@verifySSN` ([`crate::verify_number`]): plausible US
//! social security numbers.

use crate::verify_number::digits;

/// Whether `ssnumber` is a plausible SSN: nine digits, not all
/// sequential or repeated, no zero area, group or serial, and an area
/// below 740 other than 666.
pub fn is_valid(ssnumber: &[u8]) -> bool {
    let Ok(num) = <[u32; 9]>::try_from(digits(ssnumber).collect::<Vec<_>>()) else {
        return false;
    };
    let sequential = num.windows(2).all(|w| w[1] == w[0] + 1);
    let repeated = num.iter().all(|&d| d == num[0]);

    let number = |digits: &[u32]| digits.iter().fold(0, |n, d| 10 * n + d);
    let (area, group, serial) = (number(&num[..3]), number(&num[3..5]), number(&num[5..]));
    !sequential && !repeated && area != 0 && group != 0 && serial != 0 && area < 740 && area != 666
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssn() {
        assert!(is_valid(b"078-05-1120"));
        assert!(!is_valid(b"123-45-6789"));
        assert!(!is_valid(b"111-11-1111"));
        assert!(!is_valid(b"666-12-1234"));
        assert!(!is_valid(b"000-12-1234"));
        assert!(!is_valid(b"12345678"));
    }
}
