//! The actions that make the message of a rule: `msg`, `logdata`, `tag`,
//! `severity`, and where it is logged (`log`, `nolog`, `auditlog`,
//! `noauditlog`).

use crate::engine_tests::get;
use crate::test_support::has_log;

/// A message has the severity of its rule, and the transaction the highest
/// one (the lowest number) so far.
#[test]
fn severity() {
    get("SecAction \"id:1,phase:1,pass,msg:'a'\"", "/", |t| {
        assert_eq!((t.outcome.highest_severity, t.outcome.highest_severity_value()), (None, 255));
    });
    let conf = "SecAction \"id:1,phase:1,pass,msg:'a',severity:2\"\n\
                SecAction \"id:2,phase:1,pass,msg:'b',severity:5\"";
    get(conf, "/", |t| {
        assert_eq!(t.rule_messages().iter().map(|m| m.severity()).collect::<Vec<_>>(), [Some(2), Some(5)]);
        assert_eq!(t.outcome.highest_severity, Some(2));
        assert!(has_log(t, "This rule severity is: 2 current transaction is: 255"));
    });
}
