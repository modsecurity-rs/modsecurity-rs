//! Targets excluded from a rule.

use crate::instance::ModSecurity;
use crate::rules_set::RulesBuilder;
use crate::transaction::Transaction;

/// The status of a request for `uri` with the cookie `cookie` under
/// a rule that denies any argument or cookie, with `update` after it.
fn status(update: &str, uri: &str, cookie: &str) -> Option<u16> {
    status_of("ARGS|REQUEST_COOKIES|REQUEST_HEADERS:X-Id", update, uri, cookie)
}

/// The same with the targets `targets`.
fn status_of(targets: &str, update: &str, uri: &str, cookie: &str) -> Option<u16> {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(&format!(
            "SecRuleEngine On\n\
             SecRule {targets} \"@rx .\" \"id:1,phase:1,deny,status:403\"\n{update}"
        ))
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(uri.as_bytes(), b"GET", b"1.1");
    if !cookie.is_empty() {
        t.add_request_header(b"Cookie", cookie.as_bytes());
    }
    t.process_request_headers();
    t.intervention().map(|i| i.status)
}

#[test]
fn a_regex_exclusion_excludes_its_collection_only() {
    let update = "SecRuleUpdateTargetById 1 \"!ARGS:/^id$/\"";
    assert_eq!(status(update, "/?id=1", ""), None);
    assert_eq!(status(update, "/?ID=1", ""), None);
    // A cookie with the same name is still inspected.
    assert_eq!(status(update, "/", "id=1"), Some(403));
    let update = "SecRuleUpdateTargetById 1 \"!REQUEST_COOKIES:/^id$/\"";
    assert_eq!(status(update, "/", "id=1"), None);
    assert_eq!(status(update, "/?id=1", ""), Some(403));
    // The collection name is compared ignoring case, as a plain
    // exclusion's.
    assert_eq!(status("SecRuleUpdateTargetById 1 \"!args:/^id$/\"", "/?id=1", ""), None);
    assert_eq!(status("SecRuleUpdateTargetById 1 \"!ARGS:id\"", "/", "id=1"), Some(403));

    // The names of a collection are another collection:
    // `!ARGS:/regex/` does not exclude `ARGS_NAMES`.
    let names = "ARGS_NAMES|REQUEST_COOKIES_NAMES";
    let update = "SecRuleUpdateTargetById 1 \"!ARGS:/^id$/\"";
    assert_eq!(status_of(names, update, "/?id=1", ""), Some(403));
    assert_eq!(status_of("ARGS_GET", update, "/?id=1", ""), Some(403));
    let update = "SecRuleUpdateTargetById 1 \"!ARGS_NAMES:/^id$/\"";
    assert_eq!(status_of(names, update, "/?id=1", ""), None);
    assert_eq!(status_of(names, update, "/", "id=1"), Some(403));
    assert_eq!(status_of("ARGS", update, "/?id=1", ""), Some(403));
}

/// An exclusion that names a whole target of the rule removes it: a
/// name whatever its case, a regular expression only as it is
/// written.
#[test]
fn an_exclusion_of_a_whole_target() {
    let status = |target: &str, update: &str| {
        let conf = format!(
            "SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{{REMOTE_ADDR}},setvar:ip.foo=x\"\n\
             SecRule {target} \"@rx x\" \"id:2,phase:1,deny,status:403\"\n\
             SecRuleUpdateTargetById 2 \"{update}\""
        );
        crate::engine_tests::support::status_of(&conf, "/?a=x")
    };
    assert_eq!(status("IP:foo", "!IP:foo"), None);
    assert_eq!(status("IP:foo", "!IP:FOO"), None);
    assert_eq!(status("IP:foo", "!ip:Foo"), None);
    assert_eq!(status("IP:foo", "!IP:fo"), Some(403));
    assert_eq!(status("IP:foo", "!GLOBAL:foo"), Some(403));
    assert_eq!(status("ARGS:a", "!ARGS:A"), None);
    // `\D` is not `\d`.
    assert_eq!(status("ARGS:/^\\D/", "!ARGS:/^\\D/"), None);
    assert_eq!(status("ARGS:/^\\D/", "!ARGS:/^\\d/"), Some(403));
}

/// An exclusion is honoured wherever it is written and whatever the target
/// it takes values from. (In a rule, `!X:/regex/` was ignored by the
/// target `X:key`, and by targets that an update adds; one in an update by
/// persistent collections and by targets another update adds.)
#[test]
fn an_exclusion_applies_to_every_target_of_its_collection() {
    let status = |targets: &str, updates: &str| {
        let conf = format!(
            "SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{{REMOTE_ADDR}},setvar:ip.foo=x,setvar:tx.foo=x\"\n\
             SecRule {targets} \"@rx ^x$\" \"id:2,phase:1,deny,status:403\"\n{updates}"
        );
        crate::engine_tests::support::status_of(&conf, "/?foo=x")
    };
    let update = |targets: &str| format!("SecRuleUpdateTargetById 2 \"{targets}\"\n");
    for collection in ["ARGS", "ARGS_GET", "TX", "IP"] {
        let target = |key: &str| format!("{collection}{key}");
        for inspected in ["", ":foo", ":/^f/"].map(target) {
            assert_eq!(status(&inspected, ""), Some(403), "{inspected}");
            for (excluded, applies) in
                [(":foo", true), (":FOO", true), (":/^FO/", true), (":bar", false), (":/^o/", false)]
            {
                let excluded = format!("!{}", target(excluded));
                let expected = if applies { None } else { Some(403) };
                let both = format!("{inspected}|{excluded}");
                // Both in the rule, the exclusion in an update, the target
                // in an update, both in updates (in either order).
                assert_eq!(status(&both, ""), expected, "{both}");
                assert_eq!(status(&inspected, &update(&excluded)), expected, "{both}");
                assert_eq!(status(&format!("REQUEST_METHOD|{excluded}"), &update(&inspected)), expected, "{both}");
                for updates in [[&inspected, &excluded], [&excluded, &inspected]] {
                    let updates = updates.map(|targets| update(targets)).concat();
                    assert_eq!(status("REQUEST_METHOD", &updates), expected, "{both}");
                }
            }
        }
    }
    // The number of values is of all of them.
    let count = "SecRule &ARGS|!ARGS:foo \"@eq 1\" \"id:1,phase:1,deny,status:403\"";
    assert_eq!(crate::engine_tests::support::status_of(count, "/?foo=x"), Some(403));
    // A target the transaction removes, that an update added.
    let removed = format!(
        "SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS\"\n\
         SecRule REQUEST_METHOD \"@rx ^x$\" \"id:2,phase:1,deny,status:403\"\n{}",
        update("ARGS")
    );
    assert_eq!(crate::engine_tests::support::status_of(&removed, "/?foo=x"), None);
}
