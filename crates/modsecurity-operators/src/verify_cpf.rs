//! The check of `@verifyCPF` ([`crate::verify_number`]): Brazilian CPF
//! numbers (taxpayer IDs) whose check digits are valid.

use crate::verify_number::digits;

/// Whether `cpfnumber` holds a valid CPF: 11 digits, not a known bad
/// number, and both check digits right.
pub fn is_valid(cpfnumber: &[u8]) -> bool {
    let Ok(cpf) = <[u32; 11]>::try_from(digits(cpfnumber).take(11).collect::<Vec<_>>()) else {
        return false;
    };
    // Known bad: one digit repeated, and the digits in order.
    if cpf.iter().all(|&d| d == cpf[0]) || cpf == [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0] {
        return false;
    }
    // The check digit of the digits before it, weighted 2, 3, ... from the
    // last one back.
    let check = |digits: &[u32]| {
        let sum: u32 = digits.iter().rev().zip(2..).map(|(d, weight)| d * weight).sum();
        if sum % 11 < 2 { 0 } else { 11 - sum % 11 }
    };
    cpf[9] == check(&cpf[..9]) && cpf[10] == check(&cpf[..10])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpf() {
        assert!(is_valid(b"529.982.247-25"));
        assert!(!is_valid(b"529.982.247-26"));
        assert!(!is_valid(b"111.111.111-11"));
        assert!(!is_valid(b"5299822472"));
    }

    /// A NUL byte is a byte like any other: the digits after it count.
    #[test]
    fn nul_byte_in_a_candidate() {
        assert!(is_valid(b"529.982\0.247-25"));
        assert!(!is_valid(b"529.982\0.247-26"));
    }
}
