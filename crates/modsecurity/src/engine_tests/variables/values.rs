//! The values of variables in a transaction.

use crate::actions::set_var::Destination;
use crate::collection::Persistent;
use crate::instance::ModSecurity;
use crate::rule::{Rule, RuleKind};
use crate::rules_set::RulesBuilder;
use crate::test_support::rules_with_log;
use crate::transaction::Transaction;
use crate::variables::variable::Variable;
use crate::variables::variable_value::VariableValue;
use crate::variables::*;

fn eval(v: &Variable, t: &Transaction<'_>, rule: Option<&Rule>) -> Vec<(String, String)> {
    let mut values: Vec<VariableValue> = Vec::new();
    v.evaluate(t, rule, &mut values);
    values
        .iter()
        .map(|v| {
            (
                String::from_utf8_lossy(v.key_with_collection()).into_owned(),
                String::from_utf8_lossy(v.value()).into_owned(),
            )
        })
        .collect()
}

fn var(token: &str, sel: WrittenKey) -> Variable {
    new_variable(token, sel).unwrap_or_else(|e| panic!("no variable for {}: {e}", token))
}

fn sel_none() -> WrittenKey {
    WrittenKey::None
}

fn sel_key(k: &str) -> WrittenKey {
    WrittenKey::Name(k.to_string())
}

fn sel_re(k: &str) -> WrittenKey {
    WrittenKey::Regex(k.to_string())
}

#[test]
fn transaction_variables() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
    t.process_uri(b"/path/file.php?a=1&b=2&a=3", b"GET", b"1.1");
    t.add_request_header(b"Host", b"example.com");
    t.add_request_header(b"Cookie", b"c1=v1");

    assert_eq!(eval(&var("REMOTE_ADDR", sel_none()), &t, None), vec![("REMOTE_ADDR".into(), "1.2.3.4".into())]);
    assert_eq!(eval(&var("REQUEST_METHOD", sel_none()), &t, None), vec![("REQUEST_METHOD".into(), "GET".into())]);
    assert_eq!(eval(&var("STATUS", sel_none()), &t, None), eval(&var("RESPONSE_STATUS", sel_none()), &t, None));

    let mut a = eval(&var("ARGS", sel_none()), &t, None);
    a.sort();
    assert_eq!(a, vec![("ARGS:a".into(), "1".into()), ("ARGS:a".into(), "3".into()), ("ARGS:b".into(), "2".into())]);
    assert_eq!(eval(&var("ARGS", sel_key("B")), &t, None), vec![("ARGS:b".into(), "2".into())]);
    assert_eq!(eval(&var("ARGS", sel_re("^b$")), &t, None), vec![("ARGS:b".into(), "2".into())]);

    // Exclusions (`!ARGS:a`).
    let mut args = var("ARGS", sel_none());
    args.exclude(&var("ARGS", sel_key("a")));
    assert_eq!(eval(&args, &t, None), vec![("ARGS:b".into(), "2".into())]);

    // The `*_NAMES` variables.
    let mut n = eval(&var("ARGS_NAMES", sel_none()), &t, None);
    n.sort();
    assert_eq!(
        n,
        vec![
            ("ARGS_NAMES:a".into(), "a".into()),
            ("ARGS_NAMES:a".into(), "a".into()),
            ("ARGS_NAMES:b".into(), "b".into())
        ]
    );
    assert_eq!(eval(&var("ARGS_GET_NAMES", sel_key("b")), &t, None), vec![("ARGS_GET_NAMES:b".into(), "b".into())]);
    assert_eq!(eval(&var("ARGS_GET_NAMES", sel_re("b")), &t, None), vec![("ARGS_GET_NAMES:b".into(), "b".into())]);
    assert!(eval(&var("ARGS_POST_NAMES", sel_none()), &t, None).is_empty());

    assert_eq!(
        eval(&var("REQUEST_HEADERS", sel_key("host")), &t, None),
        vec![("REQUEST_HEADERS:Host".into(), "example.com".into())]
    );
    assert_eq!(eval(&var("REQUEST_COOKIES", sel_none()), &t, None), vec![("REQUEST_COOKIES:c1".into(), "v1".into())]);
}

#[test]
fn tx_collection() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.collections.tx.set(b"score", b"5");
    t.collections.tx.set(b"other", b"7");

    assert_eq!(eval(&var("TX", sel_key("score")), &t, None), vec![("TX:score".into(), "5".into())]);
    // The backend names the value with the requested key.
    assert_eq!(eval(&var("TX", sel_key("SCORE")), &t, None), vec![("TX:SCORE".into(), "5".into())]);
    assert_eq!(eval(&var("TX", sel_re("^oth")), &t, None), vec![("TX:other".into(), "7".into())]);
    let mut all = eval(&var("TX", sel_none()), &t, None);
    all.sort();
    assert_eq!(all, vec![("TX:other".into(), "7".into()), ("TX:score".into(), "5".into())]);

    t.collections.tx.remove(b"score");
    assert!(eval(&var("TX", sel_key("score")), &t, None).is_empty());
}

#[test]
fn persistent_collections_are_compartmentalised() {
    let ms = ModSecurity::new();
    let (mut rules, _log) = rules_with_log();
    rules.properties.settings.web_app_id = Some("app".to_string());
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    // The persistent collections may live on disk (LMDB): use keys
    // unique to this run.
    let nonce = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    );
    let ip_key = format!("ip-{}", nonce);
    t.collections.persistent_mut(Persistent::Ip).set_key(ip_key.as_bytes().to_vec());
    t.collections.persistent_mut(Persistent::Global).set_key(format!("global-{}", nonce).into_bytes());
    t.collections.persistent_mut(Persistent::Session).set_key(format!("sess-{}", nonce).into_bytes());
    t.collections.persistent_mut(Persistent::User).set_key(format!("user-{}", nonce).into_bytes());
    t.collections.persistent_mut(Persistent::Resource).set_key(format!("res-{}", nonce).into_bytes());

    for c in ["IP", "GLOBAL", "SESSION", "USER", "RESOURCE"] {
        let collection = Destination::parse(c.as_bytes()).unwrap();
        collection.store(&mut t, b"key1", b"v1");
        let got = eval(&var(c, sel_key("key1")), &t, None);
        assert_eq!(got.len(), 1, "{}", c);
        assert_eq!(got[0].1, "v1", "{}", c);
    }
    // The stored key carries the collection key and the web app id.
    assert_eq!(
        ms.collection(Persistent::Ip).get(format!("{}::app::key1", ip_key).as_bytes()),
        Ok(Some(b"v1".to_vec()))
    );

    // IP del uses the same compartments.
    Destination::parse(b"IP").unwrap().remove(&mut t, b"key1");
    assert!(eval(&var("IP", sel_key("key1")), &t, None).is_empty());
    // SESSION too. (C++ deletes under the key of the IP collection
    // instead of the web application's, which removes nothing.)
    Destination::parse(b"SESSION").unwrap().remove(&mut t, b"key1");
    assert!(eval(&var("SESSION", sel_key("key1")), &t, None).is_empty());
}

#[test]
fn rule_variable_walks_the_chain() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    use crate::actions::seclang::RuleActions;
    use crate::rule::RuleProperty;
    let properties = vec![RuleProperty::Id(10), RuleProperty::Rev("3".to_string())];
    let mut parent = Rule::new(RuleActions { properties, ..Default::default() }, "f", 1, RuleKind::SecAction);
    let sev = crate::actions::severity::Severity::new("2").unwrap();
    let actions = vec![crate::actions::rule_action::RuleAction::Severity(sev)];
    let child = Rule::new(RuleActions { actions, ..Default::default() }, "f", 2, RuleKind::SecAction);
    parent.chain_to(child);
    let child = parent.next_in_chain().unwrap();

    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    // Outside of the chain evaluation the child has no parent.
    assert!(eval(&var("RULE", sel_key("id")), &t, Some(child)).is_empty());

    t.eval.chained_rule_parents.push(&parent);
    assert_eq!(eval(&var("RULE", sel_key("id")), &t, Some(child)), vec![("RULE:id".into(), "10".into())]);
    assert_eq!(eval(&var("RULE", sel_key("rev")), &t, Some(child)), vec![("RULE:rev".into(), "3".into())]);
    assert_eq!(eval(&var("RULE", sel_key("severity")), &t, Some(child)), vec![("RULE:severity".into(), "2".into())]);
    assert_eq!(eval(&var("RULE", sel_re("^rev")), &t, Some(child)), vec![("RULE:rev".into(), "3".into())]);
    // Case sensitive element.
    assert!(eval(&var("RULE", sel_key("ID")), &t, Some(child)).is_empty());
    assert_eq!(
        eval(&var("RULE", sel_none()), &t, Some(child)),
        vec![("RULE:id".into(), "10".into()), ("RULE:rev".into(), "3".into()), ("RULE:severity".into(), "2".into())]
    );
    // No rule: id is still looked up (finds nothing), rev needs a rule.
    assert!(eval(&var("RULE", sel_key("id")), &t, None).is_empty());
    let mut values = Vec::new();
    var("RULE", sel_key("id")).evaluate(&t, Some(&parent), &mut values);
    assert_eq!(values[0].origin().len(), 1);
}

#[test]
fn env_variable() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.variable_envs.insert(b"modfoo".to_vec(), b"bar".to_vec());
    // A variable of the process: cargo sets this one for tests.
    let (process_name, process_value) = ("CARGO_PKG_NAME", env!("CARGO_PKG_NAME"));

    assert_eq!(eval(&var("ENV", sel_key("modfoo")), &t, None), vec![("ENV:modfoo".into(), "bar".into())]);
    assert!(eval(&var("ENV", sel_key("MODFOO")), &t, None).is_empty());
    assert_eq!(
        eval(&var("ENV", sel_key(process_name)), &t, None),
        vec![(format!("ENV:{process_name}"), process_value.to_string())]
    );
    let all = eval(&var("ENV", sel_none()), &t, None);
    assert!(all.contains(&("ENV:modfoo".into(), "bar".into())));
    assert!(all.contains(&(format!("ENV:{process_name}"), process_value.to_string())));
    // setenv wins over the process environment.
    t.variable_envs.insert(process_name.as_bytes().to_vec(), b"mine".to_vec());
    assert_eq!(eval(&var("ENV", sel_key(process_name)), &t, None)[0].1, "mine");
    // Exclusions.
    let mut e = var("ENV", sel_none());
    e.exclude(&var("ENV", sel_key("modfoo")));
    assert!(!eval(&e, &t, None).iter().any(|(k, _)| k == "ENV:modfoo"));
}

#[test]
fn remote_user() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    assert!(eval(&var("REMOTE_USER", sel_none()), &t, None).is_empty());
    assert_eq!(computed::remote_user_name(&t), b"");
    t.add_request_header(b"Authorization", b"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
    // Before, named `REQUEST_HEADERS:Authorization`.
    let got = eval(&var("REMOTE_USER", sel_none()), &t, None);
    assert_eq!(got, vec![("REMOTE_USER".into(), "Aladdin".into())]);
    let mut values = Vec::new();
    var("REMOTE_USER", sel_none()).evaluate(&t, None, &mut values);
    let mut header = Vec::new();
    var("REQUEST_HEADERS", sel_key("Authorization")).evaluate(&t, None, &mut header);
    assert_eq!(values[0].origin(), header[0].origin());
    assert_eq!(computed::remote_user_name(&t), b"Aladdin");

    let mut t = Transaction::new(&ms, &rules, None);
    t.add_request_header(b"Authorization", b"Digest QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
    assert!(eval(&var("REMOTE_USER", sel_none()), &t, None).is_empty());
}

#[test]
fn computed_variables() {
    let ms = ModSecurity::new();
    let (mut rules, _log) = rules_with_log();
    rules.properties.settings.web_app_id = Some("bisteka".to_string());
    let rules = rules.build();
    let t = Transaction::new(&ms, &rules, None);

    assert_eq!(eval(&var("MODSEC_BUILD", sel_none()), &t, None), vec![("MODSEC_BUILD".into(), "030018100".into())]);
    assert_eq!(eval(&var("HIGHEST_SEVERITY", sel_none()), &t, None), vec![("HIGHEST_SEVERITY".into(), "255".into())]);
    // Before, the value had an empty name.
    assert_eq!(eval(&var("WEBAPPID", sel_none()), &t, None), vec![("WEBAPPID".into(), "bisteka".into())]);

    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    for (tok, len) in
        [("TIME_DAY", 2), ("TIME_HOUR", 2), ("TIME_MIN", 2), ("TIME_SEC", 2), ("TIME_WDAY", 1), ("TIME_YEAR", 4)]
    {
        let v = eval(&var(tok, sel_none()), &t, None);
        assert_eq!(v[0].0, tok);
        assert!(all_digits(&v[0].1) && v[0].1.len() == len, "{} {}", tok, v[0].1);
    }
    let mon: i32 = eval(&var("TIME_MON", sel_none()), &t, None)[0].1.parse().unwrap();
    assert!((1..=12).contains(&mon));
    assert!(all_digits(&eval(&var("TIME_EPOCH", sel_none()), &t, None)[0].1));
    let time = &eval(&var("TIME", sel_none()), &t, None)[0];
    assert_eq!(time.0, "TIME");
    assert_eq!(time.1.len(), 8);
    assert_eq!(&time.1[2..3], ":");
}

/// `DURATION` is the time since the transaction was created, waiting
/// included (the process uses no CPU time while it sleeps), in seconds
/// with six decimals.
#[test]
fn duration_is_the_elapsed_time() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let t = Transaction::new(&ms, &rules, None);
    let duration = || {
        let values = eval(&var("DURATION", sel_none()), &t, None);
        assert_eq!(values[0].0, "DURATION");
        let (seconds, decimals) = values[0].1.split_once('.').expect("decimals");
        assert!(decimals.len() == 6 && decimals.bytes().all(|c| c.is_ascii_digit()), "{values:?}");
        assert!(!seconds.is_empty() && seconds.bytes().all(|c| c.is_ascii_digit()), "{values:?}");
        values[0].1.parse::<f64>().unwrap()
    };
    let at_start = duration();
    std::thread::sleep(std::time::Duration::from_millis(30));
    let later = duration();
    assert!(at_start < 30.0, "{at_start}");
    assert!((0.03..60.0).contains(&later) && later - at_start >= 0.03, "{at_start} {later}");
}
