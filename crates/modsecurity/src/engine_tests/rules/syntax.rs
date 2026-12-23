//! What a rule does that depends on how it is written.

/// Blanks after the `!` of an operator are skipped: the operator after them
/// is the one negated (`regression/operator-negation-blank.json`). Here,
/// what that file does not have: a `!` alone, and a second `!`.
#[test]
fn a_negation_and_nothing_to_negate() {
    for operator in ["!", "!  ! a"] {
        let rules = format!("SecRule ARGS \"{operator}\" \"id:1,phase:2,pass\"\n");
        assert!(crate::rules_set::RulesBuilder::new().load(&rules).is_err(), "{operator:?}");
    }
    // Without blanks between them, the second `!` is the expression's.
    let denied =
        |uri: &str| status_of("SecRule REQUEST_FILENAME \"!!a\" \"id:1,phase:1,deny,status:403\"", uri) == Some(403);
    assert!(denied("/b"));
    assert!(!denied("/!a"));
}

/// The status a GET of `uri` (with a `User-Agent: curl` header) gets under
/// `rules`, in phase 1; `None` when nothing intervened.
fn status_of(rules: &str, uri: &str) -> Option<u16> {
    let ms = crate::instance::ModSecurity::new();
    let mut set = crate::rules_set::RulesBuilder::new();
    set.load(&format!("SecRuleEngine On\n{rules}\n")).unwrap_or_else(|e| panic!("{rules}: {e}"));
    let set = set.build();
    let mut t = crate::transaction::Transaction::new(&ms, &set, None);
    t.process_uri(uri.as_bytes(), b"GET", b"1.1");
    t.add_request_header(b"User-Agent", b"curl");
    t.process_request_headers();
    t.intervention().map(|i| i.status)
}

#[test]
fn a_key_in_single_quotes_is_inside_them() {
    let deny = "phase:1,deny,status:403";
    let target = |t: &str, uri: &str| status_of(&format!("SecRule {t} \"@rx .\" \"id:1,{deny}\""), uri);
    assert_eq!(target("ARGS:'foo'", "/?foo=x"), Some(403));
    assert_eq!(target("ARGS:'foo'", "/?%27foo%27=x"), None);
    assert_eq!(target("\"ARGS:'foo'|ARGS:bar\"", "/?foo=x"), Some(403));
    assert_eq!(target("REQUEST_HEADERS:'User-Agent'", "/"), Some(403));
    // Spaces, commas and pipes may be inside the quotes.
    assert_eq!(target("ARGS:'a b'", "/?a%20b=x"), Some(403));
    assert_eq!(target("\"ARGS:'a b'\"", "/?a%20b=x"), Some(403));
    assert_eq!(target("ARGS:'a,b|c'", "/?a,b%7Cc=x"), Some(403));
    // A quote inside a key is part of it.
    assert_eq!(target("ARGS:foo'bar", "/?foo%27bar=x"), Some(403));
    // A regular expression in quotes may hold `|`, `,` and `=`, and
    // without quotes `=` (a lookaround).
    assert_eq!(target("ARGS:'/^a.b$/'", "/?a%20b=x"), Some(403));
    assert_eq!(target("ARGS:'/^a(?=b|c)/'", "/?ab=x"), Some(403));
    assert_eq!(target("ARGS:'/^a(?=b|c)/'", "/?ad=x"), None);
    assert_eq!(target("ARGS:'/^a{1,2}$/'|ARGS:b", "/?aa=x"), Some(403));
    assert_eq!(target("ARGS:/(?<=_)token$/", "/?csrf_token=x"), Some(403));
    assert_eq!(target("ARGS:/(?<=_)token$/", "/?token=x"), None);
    // Two of them in a list are two: the first ends at its quote.
    assert_eq!(target("ARGS:'/^a$/'|REQUEST_COOKIES|ARGS:'/^b$/'", "/?b=x"), Some(403));
    assert_eq!(target("ARGS:'/^a$/'|REQUEST_COOKIES|ARGS:'/^b$/'", "/?c=x"), None);

    // A regular expression may not hold a space, quoted or not.
    assert!(
        crate::rules_set::RulesBuilder::new()
            .load(&format!("SecRule ARGS:'/^a b$/' \"@rx .\" \"id:1,{deny}\""))
            .is_err()
    );

    // A quote opens a quoted key or regular expression: anything else
    // after it is refused, and is not a key with quotes in it.
    for malformed in ["ARGS:'foo", "ARGS:'foo'bar", "ARGS:'/a'", "ARGS:'//'", "ARGS:'/a'|ARGS:'/b/'"] {
        let error = crate::rules_set::RulesBuilder::new()
            .load(&format!("SecRule {malformed} \"@rx .\" \"id:1,{deny}\""))
            .err()
            .unwrap_or_else(|| panic!("{malformed} loaded"))
            .to_string();
        assert!(error.contains("Invalid collection key selector: '"), "{malformed}: {error}");
    }

    // Exclusions and counts read it the same way.
    assert_eq!(target("ARGS|!ARGS:'foo'", "/?foo=x"), None);
    assert_eq!(status_of(&format!("SecRule &ARGS:'foo' \"@eq 1\" \"id:1,{deny}\""), "/?foo=x"), Some(403));
    let updated = format!("SecRule ARGS \"@rx .\" \"id:1,{deny}\"\nSecRuleUpdateTargetById 1 \"!ARGS:'foo'\"");
    assert_eq!(status_of(&updated, "/?foo=x"), None);
    let removed = |ctl: &str| {
        status_of(
            &format!("SecAction \"id:2,phase:1,pass,nolog,ctl:{ctl}\"\nSecRule ARGS \"@rx .\" \"id:1,{deny},tag:t\""),
            "/?foo=x",
        )
    };
    assert_eq!(removed("ruleRemoveTargetById=1;ARGS:'foo'"), None);
    assert_eq!(removed("ruleRemoveTargetByTag=t;ARGS:'foo'"), None);
    assert_eq!(removed("ruleRemoveTargetById=1;ARGS:foo"), None);
    assert_eq!(removed("ruleRemoveTargetById=1;ARGS:'bar'"), Some(403));
}
