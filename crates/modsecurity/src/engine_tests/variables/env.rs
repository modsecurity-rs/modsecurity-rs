//! `ENV`.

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
