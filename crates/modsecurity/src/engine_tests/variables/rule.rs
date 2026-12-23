//! `RULE`.

use crate::instance::ModSecurity;
use crate::rules_set::RulesBuilder;
use crate::transaction::Transaction;

/// The macros of `RULE` give the rule's properties in every string of
/// a rule: `msg`, `logdata`, `tag`, the operator's parameter, in a
/// `SecRule` and in a `SecAction` (`setvar` in a `SecAction` is the
/// case of owasp-modsecurity/ModSecurity#3733). (They gave nothing but
/// in the `setvar` of a `SecRule`.) A `msg` that names `RULE:msg` (or a
/// `logdata` that names it back) is expanded once: inside, `RULE:msg`
/// and `RULE:logdata` give nothing.
#[test]
fn rule_macros_in_the_strings_of_a_rule() {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(
            r#"
            SecRuleEngine On
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.20=seen-20"
            SecRule TX:20 "@streq seen-%{rule.id}" "id:20,phase:1,pass,log,msg:'rule %{rule.id}',logdata:'%{rule.msg}!',tag:'id-%{rule.id}'"
            SecRule REQUEST_METHOD "@rx ." "id:30,phase:1,pass,log,msg:'m %{rule.msg} %{rule.logdata}',logdata:'d %{rule.msg}'"
            SecAction "id:108,phase:1,pass,log,msg:'action %{rule.id}',setvar:tx.rule_id=%{RULE.id}"
        "#,
        )
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    let messages: Vec<_> = t
        .rule_messages()
        .iter()
        .map(|m| {
            let tags: Vec<_> = m.tags().map(<[u8]>::to_vec).collect();
            (m.message().to_vec(), m.data().to_vec(), tags)
        })
        .collect();
    assert_eq!(
        messages,
        [
            (b"rule 20".to_vec(), b"rule 20!".to_vec(), vec![b"id-20".to_vec()]),
            // Inside the expansion of RULE:msg, RULE:msg and
            // RULE:logdata give nothing: RULE:msg is "m  ", RULE:logdata
            // "d ". The msg is "m " + "m  " + " " + "d ", the logdata
            // "d " + "m  ".
            (b"m m   d ".to_vec(), b"d m  ".to_vec(), vec![]),
            (b"action 108".to_vec(), vec![], vec![]),
        ]
    );
    assert_eq!(t.collections.tx.get(b"rule_id"), Some(&b"108"[..]));
}
