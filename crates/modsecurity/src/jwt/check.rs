//! A check: where the token is, and what it must be.

use jwt_verifier::{KeySet, Verifier};

use super::Outcome;
use crate::transaction::Transaction;
use crate::utils::system::{io_reason, now};
use crate::variables::table::{self, Stored};
use modsecurity_seclang::jwt::TokenSource;
use modsecurity_seclang::{JwtCheck, VariableName};

/// The check of a token, with its keys.
#[derive(Debug)]
pub(crate) struct Check {
    name: String,
    from: Vec<TokenSource>,
    verifier: Verifier,
}

impl Check {
    /// The check `written` in the configuration, with the keys of the file
    /// `keys`.
    pub(crate) fn load(written: JwtCheck, keys: &str) -> Result<Check, String> {
        let text = std::fs::read(keys).map_err(|e| io_reason(&e))?;
        let mut verifier = Verifier::new(KeySet::from_jwks(&text).map_err(|e| e.to_string())?);
        verifier.issuers = written.issuers;
        verifier.audiences = written.audiences;
        verifier.leeway = written.leeway.unwrap_or(verifier.leeway);
        verifier.expiry_required = written.expiry_required;
        Ok(Check { name: written.name, from: written.from, verifier })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Verifies the tokens of the request of `t`. The first one that is
    /// refused decides, and what comes after it is not looked at: a client
    /// without a good token costs one signature.
    pub(crate) fn run(&self, t: &Transaction<'_>) -> Outcome {
        let mut tokens = Vec::new();
        for source in &self.from {
            tokens.extend(tokens_in(t, source).filter(|token| !token.is_empty()));
        }
        // The same token in a header and in a cookie is one.
        tokens.sort_unstable();
        tokens.dedup();
        if tokens.is_empty() {
            return Outcome { verdict: "missing", detail: String::new(), claims: Vec::new() };
        }
        let now = now();
        let mut claims = Vec::new();
        for token in tokens {
            match self.verifier.verify(token, now) {
                Ok(verified) => claims.extend(verified.values()),
                Err(rejected) => {
                    return Outcome { verdict: rejected.name(), detail: format!(": {rejected}"), claims: Vec::new() };
                }
            }
        }
        Outcome { verdict: "valid", detail: String::new(), claims }
    }
}

/// The values of `source` in the request, each a token.
fn tokens_in<'t>(t: &'t Transaction<'_>, source: &'t TokenSource) -> impl Iterator<Item = &'t [u8]> {
    let variable = match table::stored(source.variable) {
        Some(Stored::Multi(get)) => Some(get(&t.vars)),
        _ => None,
    };
    let is_header = source.variable == VariableName::RequestHeaders;
    let values = variable.into_iter().flat_map(|variable| variable.get_all(source.key.as_bytes()));
    values.map(move |value| if is_header { without_scheme(value.value()) } else { value.value() })
}

/// The token of the header value `value`: what follows `Bearer`, in any
/// case (RFC 6750), or all of it. Another scheme (`Basic ...`) stays, and is
/// then a token that is refused: it is not one that is missing.
fn without_scheme(value: &[u8]) -> &[u8] {
    match value.split_at_checked(6) {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case(b"bearer") => match token.first() {
            Some(b' ' | b'\t') => token.trim_ascii_start(),
            _ => value,
        },
        _ => value,
    }
}

#[cfg(test)]
mod tests {
    use super::without_scheme;

    #[test]
    fn the_scheme_of_a_header() {
        for (value, token) in [
            ("Bearer a.b.c", "a.b.c"),
            ("bearer  \ta.b.c", "a.b.c"),
            ("a.b.c", "a.b.c"),
            // Not good tokens, and not missing ones.
            ("Bearer", "Bearer"),
            ("Bearera.b.c", "Bearera.b.c"),
            ("Basic YTpi", "Basic YTpi"),
            ("Bearer a.b.c, Bearer d.e.f", "a.b.c, Bearer d.e.f"),
            ("", ""),
        ] {
            assert_eq!(without_scheme(value.as_bytes()), token.as_bytes(), "{value}");
        }
    }
}
