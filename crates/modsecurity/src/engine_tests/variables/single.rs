//! The variables with one value.

/// A rule that matches `MATCHED_VAR` reports where its current value
/// is, not every value it had before.
#[test]
fn matched_var_has_the_origin_of_its_value() {
    use crate::instance::ModSecurity;
    use crate::rules_set::RulesBuilder;
    use crate::transaction::Transaction;
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(
            "SecRuleEngine On\n\
             SecRule ARGS \"@rx .\" \"id:1,phase:1,pass,log,chain\"\n\
             SecRule MATCHED_VAR \"@rx .\" \"\"\n",
        )
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/?a=1&b=2&c=3", b"GET", b"1.1");
    t.process_request_headers();
    let reference = String::from_utf8_lossy(t.rule_messages()[0].reference()).into_owned();
    // Three matches of ARGS, then one of MATCHED_VAR, set once per
    // match of ARGS: one origin.
    assert_eq!(reference, "o0,1v8,1o0,1v12,1o0,1v16,1o0,1v27,1");
}
