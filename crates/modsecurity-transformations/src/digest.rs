//! The `t:md5` and `t:sha1` transformations: the digest of the value, as
//! its bytes (a rule adds `t:hexEncode` to read it in hexadecimal).

use sha1::Digest;

/// `t:md5`.
pub fn md5(value: &mut Vec<u8>) {
    replace_with_digest::<md5::Md5>(value);
}

/// `t:sha1`.
pub fn sha1(value: &mut Vec<u8>) {
    replace_with_digest::<sha1::Sha1>(value);
}

fn replace_with_digest<D: Digest>(value: &mut Vec<u8>) {
    let digest = D::digest(&*value);
    value.clear();
    value.extend_from_slice(&digest);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{HexEncode, Md5, Sha1};

    #[test]
    fn md5_gives_the_bytes_of_the_digest() {
        assert_eq!(HexEncode.of(&Md5.of(b"abc")), b"900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(HexEncode.of(&Md5.of(b"")), b"d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn sha1_gives_the_bytes_of_the_digest() {
        assert_eq!(HexEncode.of(&Sha1.of(b"abc")), b"a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(HexEncode.of(&Sha1.of(b"")), b"da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }
}
