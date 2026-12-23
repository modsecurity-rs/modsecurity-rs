//! The variables a script reads by name (`m.getvar`, `m.getvars`): the
//! ones SecLang names, but that `RESOURCE` without a key is the value
//! `setrsc` sets, not the persistent collection.

use crate::collection::Persistent;
use crate::transaction::Transaction;
use crate::variables::variable_value::VariableValue;
use modsecurity_variables::SingleVariable;
use modsecurity_variables::table::{self, Multi};

/// `name` split at its first `.` or `:`: the collection and, when there is
/// one, the key.
fn split(name: &str) -> (&str, Option<&str>) {
    match name.find('.').or_else(|| name.find(':')) {
        Some(at) => (&name[..at], Some(&name[at + 1..])),
        None => (name, None),
    }
}

/// The multi valued variable `collection`.
fn multi(collection: &str) -> Option<&'static Multi> {
    table::MULTI.iter().find(|v| v.name.name().eq_ignore_ascii_case(collection))
}

/// The multi valued variable whose names are the variable `names`
/// (`ARGS` of `ARGS_NAMES`).
fn names_of(names: &str) -> Option<&'static Multi> {
    table::names_of(|n| n.name().eq_ignore_ascii_case(names))
}

/// The single valued variable `name`.
fn single<'t>(t: &'t Transaction<'_>, name: &str) -> Option<&'t SingleVariable> {
    let v = table::SINGLE.iter().find(|v| v.name.name().eq_ignore_ascii_case(name))?;
    Some((v.get)(&t.vars))
}

/// The value of `key` in the collection `collection` (TX or a persistent
/// one); `None` when there is no such collection.
fn collection_value(t: &Transaction<'_>, collection: &str, key: &[u8]) -> Option<Option<Vec<u8>>> {
    if collection.eq_ignore_ascii_case("TX") {
        return Some(t.collections.tx.get(key).map(<[u8]>::to_vec));
    }
    let persistent = Persistent::parse(collection.as_bytes())?;
    Some(t.stored(t.collections.persistent(persistent).get(key)))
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
        Some(key) => {
            if let Some(variable) = multi(collection) {
                (variable.get)(&t.vars).resolve_first(key.as_bytes())
            } else if let Some(of) = names_of(collection) {
                let mut names = Vec::new();
                (of.get)(&t.vars).names().resolve_key(key.as_bytes(), &mut names);
                names.first().map(|name| name.value().to_vec())
            } else {
                collection_value(t, collection, key.as_bytes())?
            }
        }
    };
    Some(value.unwrap_or_default())
}

/// Every value of the variable `name`, for `m.getvars`; `None` when no
/// variable has that name.
pub(crate) fn values(t: &Transaction<'_>, name: &str) -> Option<Vec<VariableValue>> {
    let (collection, key) = split(name);
    let mut values = Vec::new();
    if let Some(variable) = multi(collection) {
        let variable = (variable.get)(&t.vars);
        match key {
            None => variable.resolve(&mut values),
            Some(key) => variable.resolve_key(key.as_bytes(), &mut values),
        }
    } else if let Some(of) = names_of(collection) {
        let names = (of.get)(&t.vars).names();
        match key {
            None => names.resolve(&mut values),
            Some(key) => names.resolve_key(key.as_bytes(), &mut values),
        }
    } else if key.is_some() {
        return None;
    } else {
        single(t, name)?.evaluate_into(&mut values);
    }
    Some(values)
}
