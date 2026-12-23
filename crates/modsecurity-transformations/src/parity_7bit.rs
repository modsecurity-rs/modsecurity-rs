//! The `t:parityEven7bit`, `t:parityOdd7bit` and `t:parityZero7bit`
//! transformations: set or clear the high bit of every byte.

/// Sets the high bit of every byte so that the byte has even
/// (`even == true`) or odd parity: the seven low bits decide it.
fn set_parity(value: &mut [u8], even: bool) {
    for byte in value {
        let odd_ones = (*byte & 0x7f).count_ones() % 2 == 1;
        *byte = if odd_ones == even { *byte | 0x80 } else { *byte & 0x7f };
    }
}

/// `t:parityEven7bit`: sets the high bit so that every byte has even
/// parity.
pub fn even(value: &mut [u8]) {
    set_parity(value, true);
}

/// `t:parityOdd7bit`: sets the high bit so that every byte has odd
/// parity.
pub fn odd(value: &mut [u8]) {
    set_parity(value, false);
}

/// `t:parityZero7bit`: clears the high bit of every byte.
pub fn zero(value: &mut [u8]) {
    for c in value.iter_mut() {
        *c &= 0x7f;
    }
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{ParityEven7bit, ParityOdd7bit};

    #[test]
    fn every_byte_gets_the_parity_asked_for() {
        let all: Vec<u8> = (0..=0xff).collect();
        for (parity, transformed) in [(0, ParityEven7bit.of(&all)), (1, ParityOdd7bit.of(&all))] {
            for (byte, transformed) in all.iter().zip(transformed) {
                assert_eq!(transformed.count_ones() % 2, parity, "{byte:#x}");
                assert_eq!(transformed & 0x7f, byte & 0x7f);
            }
        }
    }
}
