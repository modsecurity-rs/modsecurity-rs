//! What a chain of rules is, and when it matches.

use crate::engine_tests::support::*;
use crate::rules_set::RulesBuilder;

/// A rule with the `chain` action is continued by the next `SecRule` or
/// `SecRuleScript`, whatever is between them; a `SecAction` neither
/// continues a chain nor starts one.
#[test]
fn what_continues_a_chain() {
    let status = |between: &str, second: &str| {
        let first = "SecRule ARGS:a \"@rx x\" \"id:1,phase:1,deny,status:403,chain\"";
        status_of(&format!("{first}\n{between}\nSecRule ARGS:b \"@rx {second}\" \"t:none\"\n"), "/?a=x&b=y")
    };
    for between in ["", "SecAction \"id:2,phase:1,pass\"", "SecMarker HERE", "SecAction \"id:2,phase:1,pass,chain\""] {
        assert_eq!(status(between, "y"), Some(403), "{between}");
        assert_eq!(status(between, "z"), None, "{between}");
    }
    let action = "SecAction \"id:1,phase:1,deny,status:403,chain\"\nSecRule ARGS \"@rx z\" \"id:2,phase:1,pass\"\n";
    assert_eq!(status_of(action, "/?a=x"), Some(403));
}

/// A chain the configuration ended before does not match, but the
/// `setvar`s of its rules run as each matches.
#[test]
fn a_chain_without_its_last_rule_does_not_match() {
    let chain = "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,status:403,setvar:tx.a=1,chain\"\n\
                 SecRule ARGS \"@rx x\" \"setvar:tx.b=1,chain\"\n";
    assert_eq!(status_of(chain, "/?a=x"), None);
    // The rules after it are loaded on their own: one load, one chain.
    let mut rules = RulesBuilder::new();
    rules.load(&format!("SecRuleEngine On\n{chain}")).unwrap();
    rules.load("SecRule TX:b \"@streq 1\" \"id:2,phase:1,deny,status:404\"\n").unwrap();
    assert_eq!(status_under(&rules.build(), "/?a=x"), Some(404));
}
