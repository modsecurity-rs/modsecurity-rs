//! `xmlns`.

use crate::rules_set::RulesBuilder;

/// As written in a rule: the `:` of the URI is not the end of the action's
/// name.
#[test]
fn a_rule_with_a_urn_namespace_loads() {
    let rule = |id: u32, ns: &str| format!("SecRule XML:/p:a \"@rx x\" \"id:{id},phase:2,pass,xmlns:{ns}\"");
    let mut rules = RulesBuilder::new();
    rules.load(&rule(1, "p=urn:example:ns")).unwrap();
    rules.load(&rule(2, "p=https://x/ns")).unwrap();
    assert!(rules.load(&rule(3, "p=example.com/ns")).is_err());
}
