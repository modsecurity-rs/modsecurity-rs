//! Transformations as a rule applies them, and `multiMatch`.

use std::sync::Arc;

use crate::actions::transformation::Transformation;
use crate::engine_tests::support::status_of;
use crate::instance::ModSecurity;
use crate::rules_set::RulesBuilder;
use crate::rules_set::properties::{ConfigUnicodeMap, UnicodeMap};
use crate::transaction::Transaction;

/// `t:sha256` (not in the original ModSecurity) in a rule: the value
/// becomes the 32 bytes of its digest, which `t:hexEncode` writes in
/// hexadecimal. The name is read in any case, as every other.
#[test]
fn sha256_in_a_rule() {
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    for name in ["sha256", "SHA256"] {
        let conf = format!(
            "SecRule ARGS:a \"@streq {ABC}\" \"id:1,phase:1,deny,status:403,t:none,t:{name},t:hexEncode\"\n\
             SecRule ARGS:b \"@eq 32\" \"id:2,phase:1,deny,status:402,t:none,t:{name},t:length\""
        );
        assert_eq!(status_of(&conf, "/?a=abc"), Some(403), "{name}");
        assert_eq!(status_of(&conf, "/?a=abd"), None, "{name}");
        assert_eq!(status_of(&conf, "/?b="), Some(402), "{name}");
    }
}

/// `t:urlDecodeUni` uses the map of `SecUnicodeMapFile`, when one is set
/// with a code page.
#[test]
fn url_decode_uni_uses_the_configured_map() {
    let ms = ModSecurity::new();
    let mut table = UnicodeMap::default();
    table.set(0x0391, b'A');
    let map = Arc::new(table);
    let decoded = |code_page| {
        let mut rules = RulesBuilder::new();
        rules.properties.unicode_map = Some(ConfigUnicodeMap { code_page, map: map.clone() });
        let rules = rules.build();
        let t = Transaction::new(&ms, &rules, None);
        let mut value = b"%u0391".to_vec();
        Transformation::named("urlDecodeUni").unwrap().transform(&mut value, &t);
        value
    };
    assert_eq!(decoded(20127), b"A");
    assert_eq!(decoded(0), b"\x91");
}

/// Every value a transformation produces is inspected, whatever the
/// transformation says about having changed it. (`t:normalisePath` turns
/// `a/..` into nothing without reporting a change, so that value used to be
/// skipped; C++ does the same.)
#[test]
fn multi_match_inspects_every_value_that_differs() {
    let denied = |operator: &str, uri: &str| {
        let conf =
            format!("SecRule ARGS:p \"{operator}\" \"id:1,phase:1,deny,multiMatch,t:none,t:normalisePath,t:length\"");
        status_of(&conf, uri).is_some()
    };
    // The original value, the normalised one (empty) and its length.
    assert!(denied("@streq a/..", "/?p=a/.."));
    assert!(denied("@rx ^$", "/?p=a/.."));
    assert!(denied("@streq 0", "/?p=a/.."));
    assert!(!denied("@streq 4", "/?p=a/.."));
    // A transformation that leaves the value alone adds nothing: "1" is
    // inspected once, and its length is "1" too.
    assert!(denied("@streq 1", "/?p=1"));
}

/// The debug log shows each value of a `multiMatch` rule where it is
/// inspected: after the transformation that gave it.
#[test]
fn the_debug_log_follows_multi_match() {
    let (mut rules, captured) = crate::engine_tests::support::rules_with_log();
    let rule = "SecRule ARGS:p \"@streq no\" \"id:1,phase:1,pass,multiMatch,t:none,t:lowercase,t:trim,t:length\"";
    rules.load(&format!("SecDebugLogLevel 9\nSecRuleEngine On\n{rule}")).unwrap();
    let rules = rules.build();
    crate::engine_tests::support::status_under(&rules, "/?p=ABC");
    let text = captured.text();
    let lines: Vec<&str> = text
        .lines()
        .filter_map(|line| line.find(" T (").or_else(|| line.find("Target value")).map(|at| line[at..].trim()))
        .collect();
    assert_eq!(
        lines,
        [
            "Target value: \"ABC\" (Variable: ARGS:p)",
            "T (1) t:lowercase: \"abc\"",
            "Target value: \"abc\" (Variable: ARGS:p)",
            "T (1) t:trim: \"abc\"",
            "T (2) t:length: \"3\"",
            "Target value: \"3\" (Variable: ARGS:p)",
        ]
    );
}
