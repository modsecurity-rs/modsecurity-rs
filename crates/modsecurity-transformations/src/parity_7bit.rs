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
    use super::*;

    #[test]
    fn parity() {
        let mut v = *b"\x01\x03\x81";
        even(&mut v);
        assert_eq!(v, *b"\x81\x03\x81");
        odd(&mut v);
        assert_eq!(v, *b"\x01\x83\x01");
        zero(&mut v);
        assert_eq!(v, *b"\x01\x03\x01");
        even(&mut []);
    }

    #[test]
    fn letters() {
        // 'A' (0x41) and 'B' (0x42) have two bits set: even parity already.
        let mut v = *b"AB";
        even(&mut v);
        assert_eq!(v, *b"AB");
        odd(&mut v);
        assert_eq!(v, [0xc1, 0xc2]);
        // 'a' (0x61) has three bits set.
        let mut v = *b"a";
        even(&mut v);
        assert_eq!(v, [0xe1]);
        let mut v = *b"a";
        odd(&mut v);
        assert_eq!(v, *b"a");
    }

    /// The high bit of the input does not count: 0x80 was left as it is
    /// by `t:parityEven7bit` (one bit set, odd parity) and 0x81 cleared
    /// to 0x01 (odd parity too).
    #[test]
    fn a_byte_with_the_high_bit_set_gets_the_parity_asked_for() {
        let mut v = [0x80, 0x81, 0xff];
        even(&mut v);
        assert_eq!(v, [0x00, 0x81, 0xff]);
        let mut v = [0x80, 0x81, 0xff];
        odd(&mut v);
        assert_eq!(v, [0x80, 0x01, 0x7f]);
    }

    #[test]
    fn every_byte_gets_the_parity_asked_for() {
        for b in 0..=0xffu8 {
            let mut e = [b];
            even(&mut e);
            assert_eq!(e[0].count_ones() % 2, 0, "{b:#x}");
            assert_eq!(e[0] & 0x7f, b & 0x7f);
            let mut o = [b];
            odd(&mut o);
            assert_eq!(o[0].count_ones() % 2, 1, "{b:#x}");
            assert_eq!(o[0] & 0x7f, b & 0x7f);
        }
    }
}
