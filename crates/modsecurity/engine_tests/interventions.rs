//! The intervention a transaction hands out.

use crate::engine_tests::support::server_log;
use crate::instance::{ModSecurity, ServerLogFormat};
use crate::rule_set::RulesBuilder;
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

/// Rules with an expression that would search the body for minutes, and
/// what the request with that body gets: the status it is denied with, the
/// ids of the rules that matched, and the server log.
fn slow_body(conf: &str) -> (Option<(u16, String)>, Vec<u64>, Vec<String>) {
    let mut ms = ModSecurity::new();
    let seen = server_log(&mut ms, ServerLogFormat::Text);
    let mut rules = RulesBuilder::new();
    rules
        .load(&format!(
            "SecRequestBodyAccess On\n{conf}\n\
             SecRule REQUEST_BODY \"@rx a+[bc]\" \"id:1,phase:2,deny,status:406\"\n\
             SecRule REQUEST_BODY \"!@rx a+[bc]\" \"id:2,phase:2,pass,nolog,auditlog\"\n\
             SecRule REQUEST_URI \"@rx ^/x\" \"id:3,phase:2,pass,nolog,auditlog\"\n\
             SecRule MSC_PCRE_LIMITS_EXCEEDED|TX:MSC_PCRE_ERROR \"@eq 1\" \"id:4,phase:5,pass,nolog,auditlog\"\n"
        ))
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/x", b"POST", b"1.1");
    t.process_request_headers();
    t.append_request_body(&vec![b'a'; 4 << 20]);
    t.process_request_body();
    let denied = t.intervention().map(|it| (it.status, it.log));
    t.process_logging();
    assert_eq!(t.intervention(), None, "denied once, and not in the logging phase");
    let matched = t.rule_messages().iter().map(|m| m.rule.logged_id()).collect();
    (denied, matched, std::mem::take(&mut seen.lock().unwrap()))
}

/// A request whose regular expressions take longer than `SecPcreTimeLimit`
/// is denied: the rules cannot tell what is in it.
#[cfg(feature = "pcre2")]
#[test]
fn a_request_past_the_time_limit_of_regular_expressions_is_denied() {
    let (denied, matched, log) = slow_body("SecRuleEngine On\nSecPcreTimeLimit 20");
    let expected = "ModSecurity: Access denied with code 403. The regular expressions of the rules took longer than \
                    SecPcreTimeLimit (20 ms) in one transaction, the last one in rule 1";
    assert_eq!(denied, Some((403, expected.to_string())));
    assert_eq!((matched, log), (vec![4], vec![]), "no other rule of the phase runs");
}

/// With `DetectionOnly` nothing is denied: the searches that are left fail,
/// which is neither a match nor a mismatch, and the server log says it.
#[cfg(feature = "pcre2")]
#[test]
fn the_time_limit_of_regular_expressions_with_detection_only() {
    let (denied, matched, log) = slow_body("SecRuleEngine DetectionOnly\nSecPcreTimeLimit 20");
    assert_eq!((denied, matched), (None, vec![4]));
    let expected = "ModSecurity: Warning. The regular expressions of the rules took longer than SecPcreTimeLimit \
                    (20 ms) in one transaction, the last one in rule 1: later searches fail";
    assert_eq!(log, [expected]);
}

/// A request in the time is not touched, nor is one without a limit.
#[test]
fn a_request_within_the_time_limit_of_regular_expressions() {
    for conf in ["SecPcreTimeLimit 60000", "SecPcreTimeLimit 0", ""] {
        let conf = format!("SecRuleEngine On\n{conf}\nSecRule REQUEST_URI \"@rx x\" \"id:9,phase:2,deny,status:405\"");
        let (denied, matched, log) = slow_body(&conf);
        assert_eq!((denied.map(|(status, _)| status), matched, log.len()), (Some(405), vec![9], 0), "{conf}");
    }
}
