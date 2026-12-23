//! MD5 and SHA-1 digests as hexadecimal text (the `md-5` and `sha1`
//! crates).

use ::sha1::Digest;

use crate::utils::string::string_to_hex;

/// The MD5 digest of `input`, in lowercase hexadecimal.
pub fn md5_hex(input: &[u8]) -> String {
    string_to_hex(&::md5::Md5::digest(input))
}

/// The SHA-1 digest of `input`, in lowercase hexadecimal.
pub fn sha1_hex(input: &[u8]) -> String {
    string_to_hex(&::sha1::Sha1::digest(input))
}
