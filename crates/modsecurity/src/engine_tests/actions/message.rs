//! The actions that make the message of a rule: `msg`, `logdata`, `tag`,
//! `severity`, and where it is logged (`log`, `nolog`, `auditlog`,
//! `noauditlog`).

use crate::engine_tests::get;
use crate::test_support::has_log;

#[test]
fn text() {
    let conf = "SecAction \"id:1,phase:1,pass,msg:'m %{REQUEST_METHOD}',logdata:'d1',tag:'t1',tag:'t2'\"";
    get(conf, "/", |t| {
        let [message] = t.rule_messages() else { panic!("one message") };
        assert_eq!(message.message(), b"m GET");
        assert_eq!(message.data(), b"d1");
        assert_eq!(message.tags().collect::<Vec<_>>(), [b"t1", b"t2"]);
        assert!(has_log(t, "Saving msg: m GET"));
        assert!(has_log(t, "Rule tag: t2"));
    });
}

/// Whether the message of a rule with these actions goes to the server log
/// and to the audit log. A message that goes to neither is not kept.
#[test]
fn where_it_is_logged() {
    for (actions, logged) in [
        ("", Some((true, true))),
        (",nolog", None),
        (",nolog,auditlog", Some((false, true))),
        (",nolog,auditlog,log", Some((true, true))),
        (",log,noauditlog", Some((true, false))),
        // Without a `log` or a `nolog`, the server log follows the audit log.
        (",noauditlog", None),
    ] {
        get(&format!("SecAction \"id:1,phase:1,pass,msg:'m'{actions}\""), "/", |t| {
            let messages = t.rule_messages().iter().map(|m| (m.server_logged(), m.audit_logged()));
            assert_eq!(messages.collect::<Vec<_>>(), Vec::from_iter(logged), "{actions}");
        });
    }
    let conf = "SecAction \"id:1,phase:1,pass,log\"";
    assert!(get(conf, "/", |t| has_log(t, "Saving transaction to logs")));
}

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
