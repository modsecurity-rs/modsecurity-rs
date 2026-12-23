//! `ENV`.

use crate::instance::ModSecurity;
use crate::rules_set::RulesBuilder;
use crate::test_support::{rule, variable};
use crate::transaction::Transaction;
use crate::variables::Selector;

#[test]
fn a_named_variable_is_the_one_setenv_set_or_the_process_s() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    let value = |t: &Transaction<'_>, name: &str| {
        let mut values = Vec::new();
        variable("ENV", Selector::Key(name.into())).evaluate(t, &rule(), &mut values);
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
    // A name is spelled as it was set.
    assert_eq!(value(&t, "msrs_set"), []);

    // Without a name: every variable once, in the order of the names.
    let mut all = Vec::new();
    variable("ENV", Selector::All).evaluate(&t, &rule(), &mut all);
    let names: Vec<Vec<u8>> = all.iter().map(|v| v.key().to_vec()).collect();
    assert!(names.is_sorted() && names.iter().filter(|n| *n == b"PATH").count() == 1);
    assert!(names.contains(&b"MSRS_SET".to_vec()));

    // `!ENV:name` takes one out.
    let mut without = variable("ENV", Selector::All);
    without.exclude(&variable("ENV", Selector::Key("MSRS_SET".into())));
    let mut rest = Vec::new();
    without.evaluate(&t, &rule(), &mut rest);
    assert_eq!(rest.len(), all.len() - 1);
    assert!(!rest.iter().any(|v| v.key() == b"MSRS_SET"));
}
