//! The `t:md5`, `t:sha1` and `t:sha256` transformations: the digest of the
//! value, as its bytes (a rule adds `t:hexEncode` to read it in
//! hexadecimal).

use sha1::Digest;

/// `t:md5`.
pub fn md5(value: &mut Vec<u8>) {
    replace_with_digest::<md5::Md5>(value);
}

/// `t:sha1`.
pub fn sha1(value: &mut Vec<u8>) {
    replace_with_digest::<sha1::Sha1>(value);
}

/// `t:sha256`. Not a transformation of the original ModSecurity.
pub fn sha256(value: &mut Vec<u8>) {
    replace_with_digest::<sha2::Sha256>(value);
}

fn replace_with_digest<D: Digest>(value: &mut Vec<u8>) {
    let digest = D::digest(&*value);
    value.clear();
    value.extend_from_slice(&digest);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{HexEncode, Sha256};

    /// The vectors of FIPS 180-4 (the empty message, one block, two
    /// blocks), and a value of bytes that are not text.
    #[test]
    fn sha256_gives_the_bytes_of_the_digest() {
        let hex = |value: &[u8]| String::from_utf8(HexEncode.of(&Sha256.of(value))).unwrap();
        assert_eq!(Sha256.of(b"abc").len(), 32);
        assert_eq!(hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(hex(&[0, 0xff, b'\n']), "712450d3c4a79eea9509e75dc1dacdeff58034df538536cfae2da882bd8a0c50");
    }
}
