//! Verification of JSON Web Tokens (RFC 7519) signed as a JWS in its
//! compact form (RFC 7515), against the keys of a JWK set (RFC 7517).
//!
//! A [`Verifier`] has the keys and what the claims must say. It gives the
//! [`Claims`] of a token that is good, and says why it refuses one that is
//! not ([`Rejected`]):
//!
//! ```
//! use jwt_verifier::{KeySet, Rejected, Verifier};
//!
//! let keys = KeySet::from_jwks(br#"{"keys": [{
//!     "kty": "OKP", "crv": "Ed25519", "kid": "2026",
//!     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
//! }]}"#).unwrap();
//! let verifier = Verifier { issuers: vec!["https://login.example.com".into()], ..Verifier::new(keys) };
//! let now = 1_766_000_000;
//! assert!(matches!(verifier.verify(b"not a token", now), Err(Rejected::Malformed(_))));
//! ```
//!
//! The rules of RFC 8725 (the best practices for JWTs) that shape it:
//!
//! - A key is for one algorithm, the one its JWK says or the usual one of
//!   its type ([`Algorithm`]). The `alg` of a token only selects among the
//!   keys: a token cannot have an RSA key used as the secret of an HMAC,
//!   and there is no key for `none`.
//! - The keys come from the key set only. The header parameters that carry a
//!   key or say where one is (`jwk`, `jku`, `x5c`, `x5u`) are not read.
//! - A token must have an expiry, unless the verifier is told otherwise.
//! - Nothing of a token is given out before its signature is verified.
//!
//! Encrypted tokens (JWE) are not supported: they are
//! [`Rejected::Malformed`].

// Why this crate and not `jsonwebtoken` (looked at in version 12), which is
// well maintained and does the decoding, the signature and the checks of the
// times, the issuer and the audience:
//
// - It has no support for `ring`, which verifies the signatures here and is
//   in the tree of the engine through rustls. It would bring a second
//   implementation of the algorithms: aws-lc (a C library to build) or
//   RustCrypto (about a dozen crates).
// - Its choice between the two is one for the whole process. An application
//   that embeds the engine and uses `jsonwebtoken` with the other one would
//   have both features on, and then it panics at the first token, unless the
//   application installs a provider. An adapter for `ring` would be installed
//   for the whole process too.
// - What a key set may have, which key is for which algorithm, the reasons
//   and the claims as names and texts would still be written here.
//
// It is worth another look when it supports `ring`, or takes the provider as
// an argument. The two were compared on generated tokens: see the commit
// that added this crate.

#![forbid(unsafe_code)]

mod claims;
mod keys;
mod token;

#[cfg(test)]
mod tests;

pub use claims::Claims;
pub use keys::{Algorithm, KeySet, KeySetError};

use std::fmt;

use token::Token;

/// What a token must be to be accepted.
#[derive(Debug)]
pub struct Verifier {
    /// The keys, one of which must have signed the token.
    pub keys: KeySet,
    /// The issuers accepted (`iss`). Empty: any, also none.
    pub issuers: Vec<String>,
    /// The audiences accepted (`aud`): the token must be for one of them.
    /// Empty: any, also none.
    pub audiences: Vec<String>,
    /// How far the clock of the issuer may be from this one, in seconds.
    pub leeway: u32,
    /// Whether a token without an expiry (`exp`) is refused.
    pub expiry_required: bool,
}

impl Verifier {
    /// Tokens signed with one of `keys`, of any issuer and for any
    /// audience, that have an expiry; the clocks may be a minute apart.
    pub fn new(keys: KeySet) -> Self {
        Verifier { keys, issuers: Vec::new(), audiences: Vec::new(), leeway: 60, expiry_required: true }
    }

    /// The claims of `token` when it is good at the time `now` (seconds
    /// since 1970), or why it is not. The signature is checked first: every
    /// reason after [`Rejected::BadSignature`] is one of a token that a
    /// holder of a key signed.
    pub fn verify(&self, token: &[u8], now: i64) -> Result<Claims, Rejected> {
        let token = Token::read(token)?;
        self.keys.verify(&token)?;
        let claims = Claims::read(token.payload)?;
        self.check_times(&claims, now)?;
        if !self.issuers.is_empty() && !claims.text("iss").is_some_and(|iss| self.issuers.iter().any(|i| i == iss)) {
            return Err(Rejected::WrongIssuer);
        }
        if !self.audiences.is_empty() && !claims.audiences().any(|aud| self.audiences.iter().any(|a| a == aud)) {
            return Err(Rejected::WrongAudience);
        }
        Ok(claims)
    }

    fn check_times(&self, claims: &Claims, now: i64) -> Result<(), Rejected> {
        let (now, leeway) = (now as f64, f64::from(self.leeway));
        match claims.time("exp")? {
            // The token is not good at that time itself (RFC 7519, 4.1.4).
            Some(exp) if now >= exp + leeway => return Err(Rejected::Expired),
            None if self.expiry_required => return Err(Rejected::NoExpiry),
            _ => {}
        }
        match claims.time("nbf")? {
            Some(nbf) if now + leeway < nbf => Err(Rejected::NotYetValid),
            _ => Ok(()),
        }
    }
}

/// Why a token is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejected {
    /// It is not a signed token, or a part of it cannot be read: what is
    /// wrong with it.
    Malformed(&'static str),
    /// No key of the set is for it: none has its key id (`kid`) and its
    /// algorithm.
    UnknownKey {
        alg: String,
        kid: Option<String>,
    },
    /// The signature is not the one of the key.
    BadSignature,
    /// It has no expiry.
    NoExpiry,
    Expired,
    NotYetValid,
    /// Its issuer is not one of those accepted, or it has none.
    WrongIssuer,
    /// It is not for one of the audiences accepted.
    WrongAudience,
}

impl Rejected {
    /// The reason as one word, for a program to compare: `expired`,
    /// `bad_signature`, ...
    pub fn name(&self) -> &'static str {
        match self {
            Rejected::Malformed(_) => "malformed",
            Rejected::UnknownKey { .. } => "unknown_key",
            Rejected::BadSignature => "bad_signature",
            Rejected::NoExpiry => "no_expiry",
            Rejected::Expired => "expired",
            Rejected::NotYetValid => "not_yet_valid",
            Rejected::WrongIssuer => "wrong_issuer",
            Rejected::WrongAudience => "wrong_audience",
        }
    }
}

impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rejected::Malformed(what) => write!(f, "not a signed token: {what}"),
            Rejected::UnknownKey { alg, kid: Some(kid) } => write!(f, "no key {kid:?} for the algorithm {alg:?}"),
            Rejected::UnknownKey { alg, kid: None } => write!(f, "no key for the algorithm {alg:?}"),
            Rejected::BadSignature => f.write_str("the signature is not valid"),
            Rejected::NoExpiry => f.write_str("it has no expiry"),
            Rejected::Expired => f.write_str("it expired"),
            Rejected::NotYetValid => f.write_str("it is not valid yet"),
            Rejected::WrongIssuer => f.write_str("its issuer is not accepted"),
            Rejected::WrongAudience => f.write_str("it is for another audience"),
        }
    }
}

impl std::error::Error for Rejected {}
