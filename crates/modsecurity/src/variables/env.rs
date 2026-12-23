//! The `ENV` variable (`ENV` / `ENV:name`): the process environment plus
//! the variables set with the `setenv` action
//! (`Transaction::variable_envs`).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use crate::transaction::Transaction;
use crate::variables::variable::Variable;
use crate::variables::variable_value::VariableValue;

/// `ENV` (every variable) or `ENV:<name>`: the process environment plus
/// what `setenv` set in the transaction.
pub(crate) fn evaluate(var: &Variable, t: &Transaction<'_>, values: &mut Vec<VariableValue>) {
    let collection = var.collection_name().as_bytes();
    let name = var.name().as_bytes();
    if !name.is_empty() {
        // One variable: what `setenv` set wins over the process's.
        let of_process = || std::env::var_os(OsStr::from_bytes(name)).map(|v| v.as_bytes().to_vec());
        let value = t.variable_envs.get(name).cloned().or_else(of_process);
        if let Some(value) = value
            && !var.key_exclusion().excludes(name)
        {
            values.push(VariableValue::with_collection(collection, name, &value));
        }
        return;
    }

    // Every variable, in the order of the names: the process environment
    // merged into a copy of what `setenv` set, which wins.
    // (`std::env::vars_os` splits each entry at the first `=` after the
    // first character, so the name of an entry starting with `=` keeps
    // that `=`.)
    let mut envs: BTreeMap<Vec<u8>, Vec<u8>> = t.variable_envs.clone();
    for (k, v) in std::env::vars_os() {
        envs.entry(k.as_bytes().to_vec()).or_insert_with(|| v.as_bytes().to_vec());
    }
    for (k, v) in &envs {
        if !var.key_exclusion().excludes(k) {
            values.push(VariableValue::with_collection(collection, k, v));
        }
    }
}
