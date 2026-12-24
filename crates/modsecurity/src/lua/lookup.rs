//! The variables a script reads by name (`m.getvar`, `m.getvars`): the
//! ones SecLang names, but that `RESOURCE` without a key is the value
//! `setrsc` sets, not the persistent collection.

use crate::transaction::Transaction;
use crate::variables::table::{self, Stored};
use crate::variables::{VariableName, VariableValue};
use modsecurity_seclang::values::Persistent;
use modsecurity_variables::SingleVariable;

/// `name` split at its first `.` or `:`: the collection and, when there is
/// one, the key.
fn split(name: &str) -> (&str, Option<&str>) {
    match name.find('.').or_else(|| name.find(':')) {
        Some(at) => (&name[..at], Some(&name[at + 1..])),
        None => (name, None),
    }
}

/// Where the transaction holds the variable of that name (in any case),
/// if it is one it holds. The other names SecLang has for a variable
/// (`STATUS_LINE`) are not known to scripts.
fn stored(name: &str) -> Option<Stored> {
    let variable = VariableName::ALL.iter().find(|variable| variable.name().eq_ignore_ascii_case(name))?;
    table::stored(*variable)
}

/// The single valued variable `name`.
fn single<'t>(t: &'t Transaction<'_>, name: &str) -> Option<&'t SingleVariable> {
    match stored(name) {
        Some(Stored::Single(get)) => Some(get(&t.vars)),
        None if name.eq_ignore_ascii_case(VariableName::Resource.name()) => Some(&t.vars.resource),
        _ => None,
    }
}

/// The value of `key` in the collection `collection` (TX or a persistent
/// one); `None` when there is no such collection.
fn collection_value(t: &Transaction<'_>, collection: &str, key: &[u8]) -> Option<Option<Vec<u8>>> {
    if collection.eq_ignore_ascii_case("TX") {
        return Some(t.tx.get(key).map(<[u8]>::to_vec));
    }
    let persistent = Persistent::from_name(collection)?;
    Some(t.stored(t.records[persistent].get(key)))
}

/// The first value of the variable `name` (empty when it has none), for
/// `m.getvar`; `None` when no variable has that name.
pub(crate) fn first_value(t: &Transaction<'_>, name: &str) -> Option<Vec<u8>> {
    let (collection, key) = split(name);
    let value = match key {
        // Without a key, RESOURCE is the single variable `setrsc` sets, not
        // the persistent collection.
        None => match single(t, name) {
            Some(variable) => variable.resolve_first(),
            None => collection_value(t, name, b"")?,
        },
        // With a key, the multi valued variables and the collections.
        Some(key) => match stored(collection) {
            Some(Stored::Multi(get)) => get(&t.vars).resolve_first(key.as_bytes()),
            Some(Stored::Names(get)) => {
                let mut names = Vec::new();
                get(&t.vars).names().resolve_key(key.as_bytes(), &mut names);
                names.first().map(|name| name.value().to_vec())
            }
            _ => collection_value(t, collection, key.as_bytes())?,
        },
    };
    Some(value.unwrap_or_default())
}

/// Every value of the variable `name`, for `m.getvars`; `None` when no
/// variable has that name.
pub(crate) fn values(t: &Transaction<'_>, name: &str) -> Option<Vec<VariableValue>> {
    let (collection, key) = split(name);
    let mut values = Vec::new();
    match (stored(collection), key) {
        (Some(Stored::Multi(get)), None) => get(&t.vars).resolve(&mut values),
        (Some(Stored::Multi(get)), Some(key)) => get(&t.vars).resolve_key(key.as_bytes(), &mut values),
        (Some(Stored::Names(get)), None) => get(&t.vars).names().resolve(&mut values),
        (Some(Stored::Names(get)), Some(key)) => get(&t.vars).names().resolve_key(key.as_bytes(), &mut values),
        (_, None) => single(t, name)?.evaluate_into(&mut values),
        (_, Some(_)) => return None,
    }
    Some(values)
}
