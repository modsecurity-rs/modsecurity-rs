//! The order in which the actions of a rule run.

use crate::collection::Persistent;
use crate::instance::ModSecurity;
use crate::test_support::*;
use crate::transaction::Transaction;

/// The debug log names an action as the reference manual spells it,
/// however the rule does.
#[test]
fn the_log_names_an_action_by_its_canonical_name() {
    let (mut rules, log) = rules_with_log();
    let conf = "SecRuleEngine On\n\
        SecRule REQUEST_URI \"@contains a\" \"id:1,phase:1,DENY,Status:403,SKIPAFTER:END,AuditLog,ctl:requestBodyAccess=Off\"\n";
    rules.load(conf).unwrap();
    let ms = ModSecurity::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
    t.process_uri(b"/a", b"GET", b"1.1");
    t.process_request_headers();
    let text = log.text();
    for line in [
        "Running (disruptive)     action: deny.",
        "Running action: status",
        "Running action: skipAfter",
        "Running action: auditlog",
        "Running action: ctl",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
}

/// The actions that name the record of a collection run before the
/// `setvar`s of their rule, wherever the rule has them: the `setvar`
/// writes to that record. (They used to run after: the count was kept
/// under the key of the rule before, at first the empty one.)
#[test]
fn a_setvar_writes_to_the_record_its_rule_names() {
    let mut rules = rules();
    let conf = "SecRuleEngine On\n\
        SecAction \"id:1,phase:1,pass,nolog,setvar:ip.hits=+1,initcol:ip=order-%{REMOTE_ADDR}\"\n\
        SecAction \"id:2,phase:1,pass,nolog,setvar:session.seen=1,setsid:order-s1,setvar:user.seen=1,setuid:order-u1\"\n\
        SecAction \"id:3,phase:1,pass,nolog,setrsc:order-r1,setvar:resource.seen=1\"\n\
        SecRule IP:hits \"@eq 1\" \"id:4,phase:1,pass,nolog,setvar:tx.read=1\"\n";
    rules.load(conf).unwrap();
    let ms = ModSecurity::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_connection("192.0.2.33", 1234, "127.0.0.1", 80);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    let c = &t.collections;
    assert_eq!(c.persistent(Persistent::Ip).key(), b"order-192.0.2.33");
    assert_eq!(c.persistent(Persistent::Ip).get(b"hits").unwrap().as_deref(), Some(&b"1"[..]));
    assert_eq!(
        (
            c.persistent(Persistent::Session).key(),
            c.persistent(Persistent::User).key(),
            c.persistent(Persistent::Resource).key()
        ),
        (&b"order-s1"[..], &b"order-u1"[..], &b"order-r1"[..])
    );
    for collection in
        [&c.persistent(Persistent::Session), &c.persistent(Persistent::User), &c.persistent(Persistent::Resource)]
    {
        assert_eq!(collection.get(b"seen").unwrap().as_deref(), Some(&b"1"[..]));
    }
    assert!(c.tx.get(b"read").is_some(), "the next rule reads the count");
    for (collection, name) in [
        (&c.persistent(Persistent::Ip), &b"hits"[..]),
        (&c.persistent(Persistent::Session), b"seen"),
        (&c.persistent(Persistent::User), b"seen"),
        (&c.persistent(Persistent::Resource), b"seen"),
    ] {
        collection.remove(name).unwrap();
    }
}

/// They run on the match of their rule, as its `setvar`s do: the next
/// rule of the chain reads the record, and a chain that does not match
/// leaves it named. Each runs once.
#[test]
fn a_chain_reads_the_record_its_first_rule_names() {
    let (mut rules, log) = rules_with_log();
    let conf = "SecRuleEngine On\n\
        SecRule REQUEST_URI \"@contains /\" \"id:1,phase:1,pass,nolog,initcol:ip=order-chain,setvar:ip.flag=7,chain\"\n\
        SecRule IP:flag \"@eq 7\" \"setvar:tx.read=1,chain\"\n\
        SecRule REQUEST_URI \"@contains nothing\" \"setvar:tx.matched=1\"\n";
    rules.load(conf).unwrap();
    let ms = ModSecurity::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    assert_eq!(t.collections.persistent(Persistent::Ip).key(), b"order-chain");
    assert!(t.collections.tx.get(b"read").is_some());
    assert!(t.collections.tx.get(b"matched").is_none());
    assert_eq!(log.text().matches("Collection `ip' initialized").count(), 1, "{}", log.text());
    t.collections.persistent(Persistent::Ip).remove(b"flag").unwrap();
}
