//! `SecAuditLogType Https`.

use crate::engine_tests::support::rules_with_log;
use crate::instance::ModSecurity;
use crate::transaction::Transaction;

/// An entry that could not be sent is reported in the debug log, as
/// one that could not be written to a file is. (It used to be dropped
/// without a word.)
#[test]
fn an_entry_that_is_not_sent_is_reported() {
    let (mut rules, log) = rules_with_log();
    // Nothing listens on port 1.
    rules.load("SecAuditEngine On\nSecAuditLogType HTTPS\nSecAuditLog http://127.0.0.1:1/log\n").unwrap();
    let ms = ModSecurity::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    t.process_logging();
    let text = log.text();
    assert!(text.contains("[1] Cannot save the audit log: "), "{text}");
    assert!(!text.contains("Request was relevant to be saved"), "{text}");
}
