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

#[cfg(test)]
mod tests {
    use crate::instance::ModSecurity;
    use crate::rules_set::RulesBuilder;
    use crate::transaction::Transaction;
    use crate::variables::{WrittenKey, new_variable};

    #[test]
    fn a_named_variable_is_the_one_setenv_set_or_the_process_s() {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let value = |t: &Transaction<'_>, name: &str| {
            let mut values = Vec::new();
            new_variable("ENV", WrittenKey::Name(name.into())).unwrap().evaluate(t, None, &mut values);
            values.into_iter().map(|v| (v.key_with_collection().to_vec(), v.value().to_vec())).collect::<Vec<_>>()
        };
        // PATH is set in the environment of every test run.
        let path = std::env::var("PATH").unwrap().into_bytes();
        assert_eq!(value(&t, "PATH"), [(b"ENV:PATH".to_vec(), path)]);
        assert_eq!(value(&t, "MSRS_NO_SUCH_VARIABLE"), []);
        t.variable_envs.insert(b"PATH".to_vec(), b"set".to_vec());
        t.variable_envs.insert(b"MSRS_SET".to_vec(), b"1".to_vec());
        assert_eq!(value(&t, "PATH"), [(b"ENV:PATH".to_vec(), b"set".to_vec())]);
        assert_eq!(value(&t, "MSRS_SET"), [(b"ENV:MSRS_SET".to_vec(), b"1".to_vec())]);

        // Without a name: every variable once, in the order of the names.
        let mut all = Vec::new();
        new_variable("ENV", WrittenKey::None).unwrap().evaluate(&t, None, &mut all);
        let names: Vec<Vec<u8>> = all.iter().map(|v| v.key().to_vec()).collect();
        assert!(names.is_sorted() && names.iter().filter(|n| *n == b"PATH").count() == 1);
        assert!(names.contains(&b"MSRS_SET".to_vec()));
    }
}
