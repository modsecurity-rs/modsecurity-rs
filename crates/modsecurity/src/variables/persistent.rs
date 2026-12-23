//! The variables of the persistent collections (`GLOBAL`, `IP`,
//! `RESOURCE`, `SESSION`, `USER`): `COL`, `COL:key` and `COL:/regex/`. Keys are
//! compartmentalised with the collection key set by
//! `initcol`/`setsid`/`setuid` and the `SecWebAppId`.
//!
//! The collection is a value ([`Persistent`]) and the variables of all
//! five are built by [`variable`]. The `RESOURCE` regex naming quirk is
//! kept. C++'s `SESSION` deletion quirk is not: a value is
//! removed where it was stored (`MIGRATION.md`).

use crate::variables::variable::{Selector, Source, Variable};
use crate::variables::{VariableError, WrittenKey};

pub use crate::collection::Persistent;

/// The variable of `collection` with `selector`: `COL`, `COL:key` or
/// `COL:/regex/`.
pub fn variable(collection: Persistent, selector: WrittenKey) -> Result<Variable, VariableError> {
    let (mut name, selector) = Selector::new(selector)?;
    // Sic: the regex variable of RESOURCE is named `RESOURCE::regex(..)`.
    if collection == Persistent::Resource && matches!(selector, Selector::Regex(_)) {
        name = name.map(|name| format!(":{name}"));
    }
    Ok(Variable::new(collection.name(), name.as_deref(), Source::Persistent(collection, selector)))
}
