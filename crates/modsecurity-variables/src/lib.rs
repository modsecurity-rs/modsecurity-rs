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
//! [`TxVariables`] are the variables rules set (`TX`). Whatever holds
//! them, variables resolve to [`VariableValue`]s.
//!
//! The variables that are not a transaction's own are not here: the
//! persistent collections (`IP`, ...) have the `modsecurity-collections`
//! crate, and the ones computed when they are read (`TIME`, `RULE`, `ENV`,
//! `XML`) are the engine's.

#![forbid(unsafe_code)]

pub mod matches;
pub mod multi;
pub mod single;
pub mod table;
pub mod tx;
pub mod value;

pub use matches::Matches;
pub use multi::MultiVariable;
pub use single::SingleVariable;
pub use table::TransactionVariables;
pub use tx::TxVariables;
pub use value::{VariableOrigin, VariableValue};

use std::sync::Arc;

use modsecurity_native::regex::{Case, Lines, Regex};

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
    /// The keys `pattern` matches: case insensitive, multi-line. The error
    /// says the pattern does not compile.
    pub fn regex(pattern: &str) -> Result<Selector, String> {
        let regex = Regex::compile(pattern.as_bytes(), Case::Insensitive, Lines::Multi).map_err(|e| e.to_string())?;
        Ok(Selector::Regex(Arc::new(regex)))
    }
}
