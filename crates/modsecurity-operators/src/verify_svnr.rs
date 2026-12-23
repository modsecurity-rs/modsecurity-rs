//! The check of `@verifySVNR` ([`crate::verify_number`]): Austrian social
//! security numbers whose check digit is valid.

use crate::verify_number::digits;

/// The weights: 3, 7, 9 for the serial number (the first three digits) and
/// 5, 8, 4, 2, 1, 6 for the date of birth (the last six); the fourth digit is
/// the check digit.
const WEIGHTS: [u32; 10] = [3, 7, 9, 0, 5, 8, 4, 2, 1, 6];

/// Whether `svnrnumber` holds a valid SVNR: 10 digits, not a known bad
/// number, and the check digit right.
pub fn is_valid(svnrnumber: &[u8]) -> bool {
    let Ok(svnr) = <[u32; 10]>::try_from(digits(svnrnumber).take(10).collect::<Vec<_>>()) else {
        return false;
    };
    // Known bad: one digit repeated, and the digits in order.
    let in_order = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 5, 6, 7, 8, 9, 0]];
    if svnr.iter().all(|&d| d == svnr[0]) || in_order.contains(&svnr) {
        return false;
    }
    let sum: u32 = svnr.iter().zip(WEIGHTS).map(|(d, weight)| d * weight).sum();
    // A remainder of 10 is written 0.
    sum % 11 % 10 == svnr[3]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svnr() {
        assert!(is_valid(b"1237 010180"));
        assert!(!is_valid(b"1238 010180"));
        assert!(!is_valid(b"0000000000"));
        assert!(!is_valid(b"123"));
    }

    /// Every known bad number is refused, also 8888888888 and
    /// 9999999999, whose check digit is right.
    #[test]
    fn known_bad_numbers() {
        for d in b'0'..=b'9' {
            assert!(!is_valid(&[d; 10]), "{}", char::from(d));
        }
        assert!(!is_valid(b"0123456789"));
        assert!(!is_valid(b"1234567890"));
        assert!(!is_valid(b"8888888888"));
        assert!(!is_valid(b"9999 999999"));
    }

    /// A NUL byte is a byte like any other: the digits after it count.
    #[test]
    fn nul_byte_in_a_candidate() {
        assert!(is_valid(b"1237\x00010180"));
        assert!(!is_valid(b"1238\x00010180"));
    }
}
