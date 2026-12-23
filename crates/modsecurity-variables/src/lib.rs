//! The variables of a transaction that hold what it was given and what it
//! computed from it: `REQUEST_METHOD`, `ARGS`, `REQUEST_HEADERS`,
//! `MATCHED_VAR`, ...
//!
//! [`TransactionVariables`] has one field for each, declared in [`table`].
//! A field is a [`SingleVariable`] (one value) or a [`MultiVariable`]
//! (values under keys, in the order of the request). The engine fills them
//! while it reads the request and the response, and the targets of rules
//! read them: a whole variable, one key or the keys a regular expression
//! matches ([`Selector`]).
//!
//! The variables with values of their own kind are not here: the
//! collections (`TX`, `IP`, ...) have the `modsecurity-collections` crate,
//! and the ones computed when they are read (`TIME`, `RULE`, `ENV`, `XML`)
//! are the engine's.

#![forbid(unsafe_code)]

pub mod matches;
pub mod multi;
pub mod single;
pub mod table;

pub use matches::Matches;
pub use multi::MultiVariable;
pub use single::SingleVariable;
pub use table::TransactionVariables;

use std::sync::Arc;

use modsecurity_native::regex::{Case, Lines, Regex};

/// The regular expression of a `COLLECTION:/regex/` selector does not
/// compile: the pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidRegex(pub String);

impl std::fmt::Display for InvalidRegex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Invalid regular expression: {}", self.0)
    }
}

impl std::error::Error for InvalidRegex {}

/// Compiles the regex of a `COLLECTION:/regex/` selector: case
/// insensitive, multi-line.
pub fn selector_regex(pattern: &str) -> Result<Regex, InvalidRegex> {
    Regex::compile(pattern.as_bytes(), Case::Insensitive, Lines::Multi).map_err(|_| InvalidRegex(pattern.to_string()))
}

/// Which entries of a variable with keys are selected: `ARGS`, `ARGS:key`
/// or `ARGS:/regex/` (and the same for `TX`, the persistent collections
/// and `RULE`).
#[derive(Debug)]
pub enum Selector {
    All,
    Key(String),
    Regex(Arc<Regex>),
}

impl Selector {
    /// The selector a rule wrote, and the name it gives the variable after
    /// its collection: none, the key, or `regex(<expression>)`.
    pub fn new(selector: modsecurity_seclang::Selector) -> Result<(Option<String>, Selector), InvalidRegex> {
        Ok(match selector {
            modsecurity_seclang::Selector::All => (None, Selector::All),
            modsecurity_seclang::Selector::Key(key) => (Some(key.clone()), Selector::Key(key)),
            modsecurity_seclang::Selector::Regex(r) => {
                (Some(format!("regex({r})")), Selector::Regex(Arc::new(selector_regex(&r)?)))
            }
        })
    }
}
