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

/// The value of the variable `name` (empty when it has none), for
/// `m.getvar`: the most recent one when a key has several. `None` when no
/// variable has that name.
pub(crate) fn value(t: &Transaction<'_>, name: &str) -> Option<Vec<u8>> {
    let (collection, key) = split(name);
    let value = match key {
        // Without a key, RESOURCE is the single variable `setrsc` sets, not
        // the persistent collection.
        None => match single(t, name) {
            Some(variable) => variable.value().to_vec(),
            None => collection_value(t, name, b"")?.unwrap_or_default(),
        },
        // With a key, the multi valued variables and the collections.
        Some(key) => match stored(collection) {
            Some(Stored::Multi(get)) => get(&t.vars).last(key.as_bytes()).unwrap_or_default().to_vec(),
            Some(Stored::Names(get)) => {
                get(&t.vars).names().get_all(key.as_bytes()).next().map_or_else(Vec::new, |name| name.value().to_vec())
            }
            _ => collection_value(t, collection, key.as_bytes())?.unwrap_or_default(),
        },
    };
    Some(value)
}

/// Every value of the variable `name`, for `m.getvars`; `None` when no
/// variable has that name.
pub(crate) fn values(t: &Transaction<'_>, name: &str) -> Option<Vec<VariableValue>> {
    let (collection, key) = split(name);
    Some(match (stored(collection), key) {
        (Some(Stored::Multi(get)), None) => get(&t.vars).iter().cloned().collect(),
        (Some(Stored::Multi(get)), Some(key)) => get(&t.vars).get_all(key.as_bytes()).cloned().collect(),
        (Some(Stored::Names(get)), None) => get(&t.vars).names().iter().cloned().collect(),
        (Some(Stored::Names(get)), Some(key)) => get(&t.vars).names().get_all(key.as_bytes()).cloned().collect(),
        (_, None) => vec![single(t, name)?.to_value()],
        (_, Some(_)) => return None,
    })
}
