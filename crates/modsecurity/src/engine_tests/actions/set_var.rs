//! `setvar`.

use crate::engine_tests::{get, load, tx};
use crate::instance::ModSecurity;
use crate::test_support::has_log;
use crate::transaction::Transaction;

#[test]
fn operations() {
    let after = |actions: &str, key: &str| {
        get(&format!("SecAction \"id:1,phase:1,pass,nolog,{actions}\""), "/", |t| tx(t, key))
    };
    let some = |value: &str| Some(value.to_string());
    assert_eq!(after("setvar:tx.foo=abc", "foo"), some("abc"));
    assert_eq!(after("setvar:tx.one", "one"), some("1"));
    assert_eq!(after("setvar:tx.score=+5", "score"), some("5"));
    assert_eq!(after("setvar:tx.score=+5,setvar:tx.score=+10,setvar:tx.score=-20", "score"), some("-5"));
    assert_eq!(after("setvar:tx.foo=abc,setvar:!tx.foo", "foo"), None);

    let conf = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.foo=abc,setvar:tx.score=-5,setvar:!tx.foo\"";
    get(conf, "/", |t| {
        assert!(has_log(t, "Saving variable: TX:foo with value: abc"));
        assert!(has_log(t, "Saving variable: TX:score with value: -5"));
        assert!(!has_log(t, "Saving variable: TX:foo with value: "));
    });
}

/// `=+` and `=-` compute in 64 bits, on the integer a value starts with (0
/// when it starts with none), and stop at the ends of the range. The
/// values are given in the request, so that they may hold any byte.
#[test]
fn arithmetic_is_64_bit_on_the_integer_a_value_starts_with() {
    let conf = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.add=%{ARGS.value},setvar:tx.add=+%{ARGS.operand},\
                setvar:tx.subtract=%{ARGS.value},setvar:tx.subtract=-%{ARGS.operand}\"";
    for (value, operand, key, expected) in [
        // Beyond 32 bits. (C++ computes in `int`: the first two wrap
        // around, and a value that does not fit an `int` counts as 0, so
        // the next two give 1 and 7.)
        ("2147483647", "1", "add", "2147483648"),
        ("-2147483648", "1", "subtract", "-2147483649"),
        ("2147483648", "1", "add", "2147483649"),
        ("7", "-2147483649", "add", "-2147483642"),
        ("0", "99999999999", "add", "99999999999"),
        // At the ends of the range.
        ("9223372036854775807", "1", "add", "9223372036854775807"),
        ("-9223372036854775808", "1", "subtract", "-9223372036854775808"),
        ("2suffix", "%20%09%2b3tail", "add", "5"),
        ("2%00tail", "3", "add", "5"),
        ("7", "", "add", "7"),
        ("-5", "x", "add", "-5"),
        ("text", "4", "add", "4"),
    ] {
        let result = get(conf, &format!("/?value={value}&operand={operand}"), |t| tx(t, key));
        assert_eq!(result.as_deref(), Some(expected), "{value} {key} {operand}");
    }
}

#[test]
fn macros_are_expanded_before_updating() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.key=score,setvar:tx.score=4"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.%{tx.key}=+%{tx.score},setvar:tx.score=-3"
        SecAction "id:3,phase:1,pass,nolog,setvar:tx.one,setvar:tx.empty=%{tx.missing},setvar:!tx.key"
    "#;
    get(conf, "/", |t| {
        for (key, expected) in [("score", Some("5")), ("one", Some("1")), ("empty", Some("")), ("key", None)] {
            assert_eq!(tx(t, key).as_deref(), expected, "{key}");
        }
    });
}

/// `=+` and `=-` read the key they write, also when it is named with a
/// macro of the rule (`%{rule.id}`, which a `SecRule` expands) or with a
/// macro that expands to nothing.
#[test]
fn arithmetic_reads_the_key_it_writes() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.5_n=10,setvar:tx.6_n=20,setvar:tx.other=7"
        SecRule REQUEST_METHOD "@rx ." "id:5,phase:1,pass,nolog,setvar:tx.%{rule.id}_n=+1"
        SecRule REQUEST_METHOD "@rx ." "id:6,phase:1,pass,nolog,setvar:tx.%{rule.id}_n=-1"
        SecAction "id:7,phase:1,pass,nolog,setvar:tx.%{tx.missing}=+1"
    "#;
    get(conf, "/", |t| {
        assert_eq!(tx(t, "5_n").as_deref(), Some("11"));
        assert_eq!(tx(t, "6_n").as_deref(), Some("19"));
        // A key that expands to nothing is the empty key, not every one.
        assert_eq!(tx(t, "").as_deref(), Some("1"));
    });
}

/// Transactions on several threads add to one value of a persistent
/// collection: none of the additions is lost (each reads and writes the
/// value in one step of the storage).
#[test]
fn concurrent_additions_to_a_persistent_collection_are_all_counted() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let ip = format!("setvar-{}-{now}", std::process::id());
    let rules = load(&format!(
        "SecAction \"id:1,phase:1,pass,nolog,initcol:ip={ip}\"\n\
         SecAction \"id:2,phase:1,pass,nolog,setvar:ip.hits=+1\"\n\
         SecRule IP:hits \"@eq 401\" \"id:3,phase:1,deny,status:403,nolog\""
    ));
    let ms = ModSecurity::new();
    let request = || {
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        t.intervention().map(|it| it.status)
    };
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| (0..50).for_each(|_| assert_eq!(request(), None)));
        }
    });
    // The 401st addition.
    assert_eq!(request(), Some(403));
}

/// A `setvar` of `SecDefaultAction` or of `SecRuleUpdateActionById` runs
/// on every match of the rule, as the rule's own do: three matching
/// arguments count three. (They ran once, when the rule's chain matched,
/// owasp-modsecurity/ModSecurity#3765, #3707.)
#[test]
fn default_and_update_setvars_count_every_match() {
    let conf = "SecDefaultAction \"phase:1,log,pass,setvar:tx.default=+1\"\n\
                SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,setvar:tx.own=+1\"\n\
                SecRuleUpdateActionById 1 \"setvar:tx.updated=+1\"\n\
                SecRule ARGS:a \"@rx x\" \"id:2,phase:1,pass,chain\"\n\
                SecRule ARGS:none \"@rx x\" \"setvar:tx.chained=+1\"";
    get(conf, "/?a=x&b=x&c=x", |t| {
        assert_eq!(tx(t, "own").as_deref(), Some("3"));
        // Rule 1's three matches, and rule 2's one: its chain does not
        // match, but its own match counts, as its own setvars would.
        assert_eq!(tx(t, "default").as_deref(), Some("4"));
        assert_eq!(tx(t, "updated").as_deref(), Some("3"));
        assert_eq!(tx(t, "chained"), None);
    });
}
