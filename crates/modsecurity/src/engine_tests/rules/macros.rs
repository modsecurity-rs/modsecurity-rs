//! Macros (`%{...}`) in the strings of a rule.

use crate::instance::ModSecurity;
use crate::rules_set::RulesBuilder;
use crate::run_time_string::*;
use crate::test_support;
use crate::transaction::Transaction;
use crate::variables::Selector;
use crate::variables::variable::Variable;
use modsecurity_seclang::values::Phase;
use std::borrow::Cow;

fn variable(name: &str, key: &str) -> Variable {
    test_support::variable(name, Selector::Key(key.into()))
}

#[test]
fn literal_fragments_preserve_bytes_and_can_be_borrowed() {
    let mut string = RunTimeString::default();
    assert_eq!(*string.text(), *b"");
    string.append_bytes(b"a");
    string.append_bytes(b"\0\xff");
    string.append_bytes(b"");
    string.append_bytes(b"z");
    assert!(!string.contains_macro());
    assert!(matches!(string.text(), Cow::Borrowed(b"a\0\xffz")));
    let (ms, rules) = (ModSecurity::new(), RulesBuilder::new());
    let rules = rules.build();
    let transaction = Transaction::new(&ms, &rules, None);
    assert!(matches!(string.expand_in_rule(&transaction, &test_support::rule()), Cow::Borrowed(b"a\0\xffz")));
}

#[test]
fn interpolation_keeps_first_value_missing_values_and_literal_order() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut transaction = Transaction::new(&ms, &rules, None);
    transaction.vars.args.set(b"key", b"first", 0);
    transaction.vars.args.set(b"key", b"second", 0);

    let mut string = RunTimeString::from_text("[");
    string.append_var(variable("ARGS", "key"));
    string.append_var(variable("ARGS", "missing"));
    string.append_bytes(b"]");
    string.append_bytes(b"\xff");
    assert!(string.contains_macro());
    assert_eq!(*string.text(), *b"[]\xff");
    assert_eq!(*string.expand_in_rule(&transaction, &test_support::rule()), *b"[second]\xff");

    let mut only_variable = RunTimeString::default();
    only_variable.append_var(variable("ARGS", "missing"));
    assert!(only_variable.contains_macro());
    assert_eq!(*only_variable.text(), *b"");
}

#[test]
/// `RULE` gives the properties of any kind of rule: a `SecAction` as a
/// `SecRule`. (C++ gives them for a `SecRule` only: issue
/// owasp-modsecurity/ModSecurity#3733.)
fn rule_macros_receive_every_kind_of_rule() {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(
            r#"
            SecAction "id:10,phase:1,pass"
            SecRule ARGS "@rx x" "id:20,phase:1,pass"
        "#,
        )
        .unwrap();
    let rules = rules.build();
    let transaction = Transaction::new(&ms, &rules, None);
    let mut string = RunTimeString::default();
    string.append_var(variable("RULE", "id"));
    let phase = rules.by_phase.for_phase(Phase::RequestHeaders);
    assert_eq!(*string.expand_in_rule(&transaction, phase[0].as_rule().unwrap()), *b"10");
    assert_eq!(*string.expand_in_rule(&transaction, phase[1].as_rule().unwrap()), *b"20");
    assert_eq!(*string.expand_in_rule(&transaction, &test_support::rule()), *b"");
}
