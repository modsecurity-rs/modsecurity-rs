//! The checks of the JSON Web Tokens of a request (`SecJwt`), with the
//! `jwt-verifier` crate.
//!
//! The engine checks and the rules decide, as with `SecOpenApiSpec`: before
//! the rules of phase 1 run, each check looks for its token in the request
//! and verifies it. The results are variables:
//!
//! | variable | value |
//! |---|---|
//! | `JWT:name` | what the check `name` gave: `valid`, `missing` (no token), or why the token is refused (`expired`, `bad_signature`, ...) |
//! | `JWT_CLAIMS:name.claim` | the claims of the tokens of the check, when it is `valid` |
//!
//! A request can carry several tokens for one check (a header and a cookie,
//! a header twice). The application uses one of them and the engine cannot
//! know which, so every one must be good.
//!
//! A rule that reads `JWT:name` when there is no check of that name gets
//! `not_configured`: the usual rule, `SecRule JWT:api "!@streq valid"`, then
//! refuses the request. Without a value it would match nothing, and a
//! misspelled name would leave the application open. It cannot be an error
//! of the configuration, which a server puts together from pieces: the
//! check may come with one that is not read yet.
//!
//! Without the `jwt` feature no check can be configured. With the rule
//! engine off, nothing is checked and the variables are empty.

#[cfg(feature = "jwt")]
mod check;
#[cfg(not(feature = "jwt"))]
mod disabled;

#[cfg(feature = "jwt")]
pub(crate) use self::check::Check;
#[cfg(not(feature = "jwt"))]
pub(crate) use self::disabled::Check;

use std::sync::Arc;

use crate::transaction::Transaction;
use crate::variables::variable::Target;
use modsecurity_seclang::VariableName;

/// Why this build has no `SecJwt`, when it has none.
pub(crate) const UNAVAILABLE: Option<&str> =
    if cfg!(feature = "jwt") { None } else { Some("This version of ModSecurity was not compiled with JWT support.") };

/// The checks of a configuration, each with a name of its own (which
/// ignores case, as the keys of the variables do).
#[derive(Debug, Default)]
pub(crate) struct Checks(Vec<Arc<Check>>);

impl Checks {
    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|check| check.name().eq_ignore_ascii_case(name))
    }

    /// Adds `check`, in the place of the one of its name.
    pub(crate) fn set(&mut self, check: Arc<Check>) {
        self.0.retain(|other| !other.name().eq_ignore_ascii_case(check.name()));
        self.0.push(check);
    }

    /// Takes from `from` the checks whose names are not here.
    pub(crate) fn merge_unset(&mut self, from: &Checks) {
        for check in &from.0 {
            if !self.has(check.name()) {
                self.0.push(check.clone());
            }
        }
    }

    /// Takes every check of `later`, in the place of those of their names.
    pub(crate) fn replace_set(&mut self, later: &Checks) {
        for check in &later.0 {
            self.set(check.clone());
        }
    }

    /// The names `targets` read in `JWT:name` that no check has.
    pub(crate) fn not_configured<'t>(&self, targets: impl Iterator<Item = &'t Target>) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for target in targets.filter(|target| target.variable.collection() == VariableName::Jwt.name()) {
            if let Some(name) = target.variable.selected_key()
                && !self.has(name)
                && !names.iter().any(|other| other.eq_ignore_ascii_case(name))
            {
                names.push(name.to_string());
            }
        }
        names
    }
}

/// What a check gave.
pub(crate) struct Outcome {
    /// `valid`, `missing`, or why a token is refused, as one word.
    verdict: &'static str,
    /// The same for the debug log, when there is more to say.
    detail: String,
    /// The names and the values of the claims.
    claims: Vec<(String, String)>,
}

impl Transaction<'_> {
    /// Before the rules of phase 1: checks the tokens of the request.
    pub(crate) fn check_jwts(&mut self) {
        let rules = self.rules;
        for name in rules.plan().jwts_not_configured() {
            crate::debug_log!(self, 1, "JWT: a rule reads JWT:{name}, and there is no SecJwt {name}");
            self.vars.jwt.add(name.as_bytes(), b"not_configured", 0);
        }
        for check in &rules.properties.jwt_checks.0 {
            let name = check.name();
            let Outcome { verdict, detail, claims } = check.run(self);
            crate::debug_log!(self, 4, "JWT: the check {name} gives {verdict}{detail}");
            self.vars.jwt.add(name.as_bytes(), verdict.as_bytes(), 0);
            for (claim, value) in claims {
                self.vars.jwt_claims.add(format!("{name}.{claim}").as_bytes(), value.as_bytes(), 0);
            }
        }
    }
}
