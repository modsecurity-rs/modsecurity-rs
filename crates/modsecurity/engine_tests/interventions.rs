//! The intervention a transaction hands out.

use crate::instance::ModSecurity;
use crate::rules_set::RulesBuilder;
use crate::transaction::Transaction;

/// An intervention handed out leaves nothing behind: a later one has
/// only what its own action set.
#[test]
fn a_later_intervention_has_no_url_of_an_earlier_redirect() {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(
            "SecRuleEngine On\n\
             SecRule REQUEST_URI \"@contains go\" \"id:1,phase:1,redirect:/elsewhere\"\n\
             SecRule REQUEST_HEADERS:X-Test \"@streq deny\" \"id:2,phase:2,deny\"\n",
        )
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/go", b"GET", b"1.1");
    t.add_request_header(b"X-Test", b"deny");
    t.process_request_headers();
    let redirect = t.intervention().unwrap();
    assert_eq!((redirect.status, redirect.url.as_deref()), (302, Some(&b"/elsewhere"[..])));
    assert_eq!(t.intervention(), None);
    t.process_request_body();
    let deny = t.intervention().unwrap();
    assert_eq!((deny.status, deny.url), (403, None));
    assert!(deny.log.contains("[id \"2\"]"));
}

/// The log of the intervention of a rule that got its disruptive
/// action from `SecRuleUpdateActionById` has the rule's message, data
/// and severity, as the one of a rule that has `deny` itself.
#[test]
fn the_log_of_an_updated_disruptive_action_has_the_message() {
    let rules = "SecRuleEngine On\n\
        SecRule REQUEST_URI \"@contains x\" \"id:2,phase:1,pass,msg:'the message',logdata:'the data',severity:2\"\n\
        SecRuleUpdateActionById 2 \"deny\"\n";
    let ms = crate::ModSecurity::new();
    let mut set = crate::RulesBuilder::new();
    set.load(rules).unwrap();
    let set = set.build();
    let mut t = crate::Transaction::new(&ms, &set, None);
    t.process_connection("127.0.0.1", 1, "127.0.0.1", 80);
    t.process_uri(b"/x", b"GET", b"1.1");
    t.process_request_headers();
    let log = t.intervention().expect("denied").log;
    let fields = [
        "ModSecurity: Access denied with code 403 (phase 1).",
        "[msg \"the message\"]",
        "[data \"the data\"]",
        "[severity \"2\"]",
    ];
    for field in fields {
        assert!(log.contains(field), "{field} in {log}");
    }
}
