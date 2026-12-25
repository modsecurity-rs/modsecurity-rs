//! The keys tokens are signed with, read from a JWK set.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::{hmac, signature};
use serde_json::{Map, Value};

use crate::Rejected;
use crate::token::Token;

/// An algorithm a token is signed with (RFC 7518, RFC 8037).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Hs256,
    Hs384,
    Hs512,
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    /// Ed25519.
    EdDsa,
}

impl Algorithm {
    /// The algorithms and their names in `alg`. (RFC 9864 calls `EdDSA`
    /// with this curve `Ed25519`.)
    const NAMES: [(&str, Algorithm); 13] = [
        ("HS256", Algorithm::Hs256),
        ("HS384", Algorithm::Hs384),
        ("HS512", Algorithm::Hs512),
        ("RS256", Algorithm::Rs256),
        ("RS384", Algorithm::Rs384),
        ("RS512", Algorithm::Rs512),
        ("PS256", Algorithm::Ps256),
        ("PS384", Algorithm::Ps384),
        ("PS512", Algorithm::Ps512),
        ("ES256", Algorithm::Es256),
        ("ES384", Algorithm::Es384),
        ("EdDSA", Algorithm::EdDsa),
        ("Ed25519", Algorithm::EdDsa),
    ];

    /// The algorithm `name`, which is case sensitive.
    pub fn from_name(name: &str) -> Option<Algorithm> {
        Self::NAMES.iter().find(|(n, _)| *n == name).map(|(_, algorithm)| *algorithm)
    }
}

/// Why a JWK set cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySetError(String);

impl fmt::Display for KeySetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KeySetError {}

/// The keys of an issuer.
#[derive(Debug)]
pub struct KeySet(Vec<Key>);

/// A key and the algorithm it is for.
struct Key {
    /// Its id (`kid`), which a token names.
    id: Option<String>,
    algorithm: Algorithm,
    material: Material,
}

/// The key does not print its secret.
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").field("id", &self.id).field("algorithm", &self.algorithm).finish_non_exhaustive()
    }
}

enum Material {
    /// The secret of an HMAC.
    Secret(hmac::Key),
    Rsa(&'static signature::RsaParameters, signature::RsaPublicKeyComponents<Vec<u8>>),
    /// A point of an elliptic curve, or an Ed25519 key.
    Point(signature::UnparsedPublicKey<Vec<u8>>),
}

impl KeySet {
    /// Reads a JWK set: `{"keys": [...]}`, as issuers publish it.
    ///
    /// The keys that are for something else are left out: those for
    /// encryption (`use`, `key_ops`) and those of a type or an algorithm
    /// that is not in [`Algorithm`]. What is wrong with a key that is for a
    /// token is an error, and so is a set without any such key.
    pub fn from_jwks(text: &[u8]) -> Result<KeySet, KeySetError> {
        let set: Value = serde_json::from_slice(text).map_err(|e| KeySetError(format!("not JSON: {e}")))?;
        let Some(Value::Array(jwks)) = set.get("keys") else {
            return Err(KeySetError("not a JWK set: it has no list `keys`".to_string()));
        };
        let mut keys = Vec::new();
        for (index, jwk) in jwks.iter().enumerate() {
            let Value::Object(jwk) = jwk else {
                return Err(KeySetError(format!("keys[{index}] is not an object")));
            };
            keys.extend(Jwk(jwk).key().map_err(|error| KeySetError(format!("keys[{index}]: {error}")))?);
        }
        if keys.is_empty() {
            return Err(KeySetError("it has no key that verifies the signature of a token".to_string()));
        }
        Ok(KeySet(keys))
    }

    /// Whether a key of the set signed `token`: one for its algorithm, with
    /// its key id. When the token names no key, or a key has no id, the
    /// algorithm alone selects.
    pub(crate) fn verify(&self, token: &Token<'_>) -> Result<(), Rejected> {
        let algorithm = Algorithm::from_name(&token.alg);
        let is_for = |key: &&Key| {
            Some(key.algorithm) == algorithm && (key.id.is_none() || token.kid.is_none() || key.id == token.kid)
        };
        let mut keys = self.0.iter().filter(is_for).peekable();
        if keys.peek().is_none() {
            return Err(Rejected::UnknownKey { alg: token.alg.clone(), kid: token.kid.clone() });
        }
        if keys.any(|key| key.signed(token.signed, &token.signature)) { Ok(()) } else { Err(Rejected::BadSignature) }
    }
}

impl Key {
    /// Whether `signature` is the one of this key for `message`.
    fn signed(&self, message: &[u8], signature: &[u8]) -> bool {
        match &self.material {
            Material::Secret(key) => hmac::verify(key, message, signature),
            Material::Rsa(parameters, key) => key.verify(parameters, message, signature),
            Material::Point(key) => key.verify(message, signature),
        }
        .is_ok()
    }
}

/// A JWK, as its JSON.
struct Jwk<'a>(&'a Map<String, Value>);

impl Jwk<'_> {
    /// The key, `None` when it is not for the signatures of tokens.
    fn key(&self) -> Result<Option<Key>, String> {
        use Algorithm::*;
        if self.text("use")?.is_some_and(|used_for| used_for != "sig") || !self.may_verify() {
            return Ok(None);
        }
        let curve = self.text("crv")?;
        // The algorithms a key of its type is for: the first one when it
        // does not say (many issuers do not).
        let algorithms: &[Algorithm] = match (self.text("kty")?.ok_or("it has no `kty`")?, curve) {
            ("oct", _) => &[Hs256, Hs384, Hs512],
            ("RSA", _) => &[Rs256, Rs384, Rs512, Ps256, Ps384, Ps512],
            ("EC", Some("P-256")) => &[Es256],
            ("EC", Some("P-384")) => &[Es384],
            ("OKP", Some("Ed25519")) => &[EdDsa],
            _ => return Ok(None),
        };
        let algorithm = match self.text("alg")? {
            None => algorithms[0],
            Some(name) => match Algorithm::from_name(name) {
                Some(algorithm) if algorithms.contains(&algorithm) => algorithm,
                Some(_) => return Err(format!("a key of its type is not for {name}")),
                None => return Ok(None),
            },
        };
        if self.0.contains_key("d") {
            return Err("it is a private key: only the public one belongs here".to_string());
        }
        let material = match algorithm {
            Hs256 => self.secret(hmac::HMAC_SHA256)?,
            Hs384 => self.secret(hmac::HMAC_SHA384)?,
            Hs512 => self.secret(hmac::HMAC_SHA512)?,
            Rs256 => self.rsa(&signature::RSA_PKCS1_2048_8192_SHA256)?,
            Rs384 => self.rsa(&signature::RSA_PKCS1_2048_8192_SHA384)?,
            Rs512 => self.rsa(&signature::RSA_PKCS1_2048_8192_SHA512)?,
            Ps256 => self.rsa(&signature::RSA_PSS_2048_8192_SHA256)?,
            Ps384 => self.rsa(&signature::RSA_PSS_2048_8192_SHA384)?,
            Ps512 => self.rsa(&signature::RSA_PSS_2048_8192_SHA512)?,
            Es256 => self.point(&signature::ECDSA_P256_SHA256_FIXED, 32)?,
            Es384 => self.point(&signature::ECDSA_P384_SHA384_FIXED, 48)?,
            EdDsa => Material::Point(signature::UnparsedPublicKey::new(&signature::ED25519, self.number("x", 32)?)),
        };
        Ok(Some(Key { id: self.text("kid")?.map(str::to_string), algorithm, material }))
    }

    /// Whether `key_ops`, when the key has it, has `verify`.
    fn may_verify(&self) -> bool {
        match self.0.get("key_ops") {
            Some(Value::Array(operations)) => operations.iter().any(|operation| operation == "verify"),
            _ => true,
        }
    }

    /// The member `name`, a string when the key has it.
    fn text(&self, name: &str) -> Result<Option<&str>, String> {
        match self.0.get(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => Err(format!("its `{name}` is not a string")),
        }
    }

    /// The bytes that are in base64url in the member `name`, which the key
    /// needs.
    fn bytes(&self, name: &str) -> Result<Vec<u8>, String> {
        let text = self.text(name)?.ok_or_else(|| format!("it has no `{name}`"))?;
        URL_SAFE_NO_PAD.decode(text).map_err(|_| format!("its `{name}` is not base64url"))
    }

    /// The bytes of the member `name`, which must be `len`.
    fn number(&self, name: &str, len: usize) -> Result<Vec<u8>, String> {
        let bytes = self.bytes(name)?;
        if bytes.len() != len {
            return Err(format!("its `{name}` has {} bytes, not {len}", bytes.len()));
        }
        Ok(bytes)
    }

    fn secret(&self, algorithm: hmac::Algorithm) -> Result<Material, String> {
        let secret = self.bytes("k")?;
        // RFC 7518, 3.2: a shorter one can be guessed from a token.
        let needed = algorithm.digest_algorithm().output_len();
        if secret.len() < needed {
            return Err(format!("its secret has {} bytes: the algorithm needs {needed}", secret.len()));
        }
        Ok(Material::Secret(hmac::Key::new(algorithm, &secret)))
    }

    fn rsa(&self, parameters: &'static signature::RsaParameters) -> Result<Material, String> {
        let without_zeros = |bytes: Vec<u8>| bytes.into_iter().skip_while(|&b| b == 0).collect::<Vec<u8>>();
        let (n, e) = (without_zeros(self.bytes("n")?), without_zeros(self.bytes("e")?));
        let bits = n.len() * 8 - n.first().map_or(0, |first| first.leading_zeros() as usize);
        if !(2048..=8192).contains(&bits) {
            return Err(format!("an RSA key of {bits} bits: 2048 to 8192 are supported"));
        }
        Ok(Material::Rsa(parameters, signature::RsaPublicKeyComponents { n, e }))
    }

    fn point(&self, algorithm: &'static signature::EcdsaVerificationAlgorithm, len: usize) -> Result<Material, String> {
        // Uncompressed: 4, x and y.
        let point = [vec![4], self.number("x", len)?, self.number("y", len)?].concat();
        Ok(Material::Point(signature::UnparsedPublicKey::new(algorithm, point)))
    }
}
