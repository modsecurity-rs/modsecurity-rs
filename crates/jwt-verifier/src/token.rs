//! A token in its parts: `header.payload.signature`, each in base64url.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};

use crate::Rejected;

/// A token whose signature is not verified yet.
pub(crate) struct Token<'t> {
    /// What the signature is of: the header and the payload as they were
    /// sent, with the dot between them.
    pub(crate) signed: &'t [u8],
    pub(crate) signature: Vec<u8>,
    /// The algorithm its header names (`alg`).
    pub(crate) alg: String,
    /// The key its header names (`kid`).
    pub(crate) kid: Option<String>,
    /// The payload, still in base64url: it is nothing before the signature
    /// is verified.
    pub(crate) payload: &'t [u8],
}

impl<'t> Token<'t> {
    pub(crate) fn read(token: &'t [u8]) -> Result<Self, Rejected> {
        let parts: Vec<&[u8]> = token.split(|&c| c == b'.').collect();
        let &[header, payload, signature] = &parts[..] else {
            return Err(Rejected::Malformed("it does not have three parts"));
        };
        let signed = &token[..header.len() + 1 + payload.len()];
        let signature = decode(signature)?;
        let mut header = json_object(header)?;
        // Extensions that must be understood: none is (RFC 7515, 4.1.11).
        if header.contains_key("crit") {
            return Err(Rejected::Malformed("its header has `crit`, which is not supported"));
        }
        let Some(Value::String(alg)) = header.remove("alg") else {
            return Err(Rejected::Malformed("its header has no `alg`"));
        };
        let kid = match header.remove("kid") {
            None => None,
            Some(Value::String(kid)) => Some(kid),
            Some(_) => return Err(Rejected::Malformed("the `kid` of its header is not a string")),
        };
        Ok(Token { signed, signature, alg, kid, payload })
    }
}

fn decode(part: &[u8]) -> Result<Vec<u8>, Rejected> {
    URL_SAFE_NO_PAD.decode(part).map_err(|_| Rejected::Malformed("a part is not base64url"))
}

/// The JSON object that is in base64url in `part`. Of a member given twice
/// the last one counts, which RFC 7519 (section 4) allows.
pub(crate) fn json_object(part: &[u8]) -> Result<Map<String, Value>, Rejected> {
    match serde_json::from_slice(&decode(part)?) {
        Ok(Value::Object(object)) => Ok(object),
        _ => Err(Rejected::Malformed("a part is not a JSON object")),
    }
}
