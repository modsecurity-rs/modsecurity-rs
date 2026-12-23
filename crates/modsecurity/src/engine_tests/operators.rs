//! Operators with the settings of the transaction.

use crate::{ModSecurity, RulesBuilder, Transaction};

/// The operators that verify a number search with `SecPcreMatchLimit`,
/// and a search that hits it is reported as `@rx` reports it. (They
/// searched without a limit.)
#[test]
fn the_verify_operators_have_the_match_limit() {
    let ms = ModSecurity::new();
    for operator in ["verifyCC", "verifySSN", "verifyCPF", "verifySVNR"] {
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine On\nSecPcreMatchLimit 2\n\
                 SecRule ARGS:v \"@{operator} (w+)+$\" \"id:1,phase:1,pass\"\n\
                 SecRule TX:MSC_PCRE_LIMITS_EXCEEDED \"@eq 1\" \"id:2,phase:1,deny,status:403\"\n"
            ))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/?v=wwwwwwwwwwwwwwwwwwwwwowwwwwwwwwww", b"GET", b"1.1");
        t.process_request_headers();
        assert_eq!(t.intervention().map(|it| it.status), Some(403), "{operator}");
    }
}
