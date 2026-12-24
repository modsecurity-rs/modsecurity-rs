//! The identifier of the machine (the `server_id` of the JSON audit log,
//! the `ModSec-unique-id` header of the HTTPS client): the SHA-1 hex digest
//! of the first ethernet MAC address followed by the machine name. (Not the
//! `UNIQUE_ID` of a transaction.)

use crate::utils::os;
use sha1::Digest;
use std::sync::OnceLock;

/// The identifier of the machine, computed once per process.
pub fn server_id() -> &'static str {
    static SERVER_ID: OnceLock<String> = OnceLock::new();
    SERVER_ID.get_or_init(|| {
        modsecurity_codec::hex::encode(&sha1::Sha1::digest((os::mac_address() + &os::machine_name()).as_bytes()))
    })
}
