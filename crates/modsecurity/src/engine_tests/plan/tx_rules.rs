//! Rules that test `TX` variables, as the paranoia checks and the defaults
//! of OWASP CRS do, with what they skip and what they report.

use super::scenarios::{Call, Scenario, see};
use crate::instance::ModSecurity;
use crate::rules_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;

fn load(conf: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load(conf).unwrap_or_else(|e| panic!("{}: {conf}", e.message()));
    rules.build()
}

/// The ids of the rules that reported a message, and the status of the
/// intervention, of a request for `uri` under `conf`.
fn reported(
    conf: &str,
    uri: &'static str,
    takes_interventions: bool,
    connector: &[(&'static str, &'static str)],
) -> String {
    let scenario = Scenario {
        uri,
        headers: Vec::new(),
        body: Vec::new(),
        calls: Call::ALL.to_vec(),
        takes_interventions,
        tx_vars: connector.to_vec(),
    };
    let seen = see(&load(conf), &scenario);
    let ids: Vec<String> = seen.messages.iter().map(|(id, _)| id.unwrap_or(0).to_string()).collect();
    let status = seen.after_calls.iter().find_map(|call| call.split_once("status: ")).map(|(_, rest)| &rest[..3]);
    format!("{} {}", ids.join(","), status.unwrap_or("-"))
}

#[test]
fn tests_of_tx_variables() {
    let conf = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.level=2,setvar:tx.Mixed=5"
        SecRule TX:level "@lt 2" "id:2,phase:1,pass,nolog,skipAfter:END_A"
        SecRule ARGS:a "@streq 1" "id:3,phase:1,pass,log,msg:'a is 1',setvar:tx.seen=+1"
        SecMarker END_A
        SecRule TX:LEVEL "@ge 2" \
            "id:4,phase:1,pass,nolog,tag:'check',msg:'level %{tx.level}',setvar:tx.high=1,skipAfter:END_B"
        SecRule ARGS:a "@streq 1" "id:5,phase:1,deny,status:500"
        SecMarker END_B
        SecRule &TX:missing "@eq 0" "id:6,phase:1,pass,log,tag:'default',msg:'no value',setvar:tx.missing=7"
        SecRule &TX:missing "@eq 0" "id:7,phase:1,pass,log,msg:'again'"
        SecRule TX:mixed "!@eq 5" "id:8,phase:1,deny,status:500"
        SecRule TX:absent "!@eq 5" "id:9,phase:1,deny,status:500"
        SecRule TX:level "@eq 2" "id:10,phase:2,pass,log,capture,msg:'chain',chain"
            SecRule TX:seen "@eq 1" "t:none,setvar:tx.chained=1"
        SecRule TX:level "@eq 2" "id:11,phase:2,pass,nolog,ctl:ruleRemoveTargetById=12;TX:level"
        SecRule TX:level "@eq 2" "id:12,phase:2,deny,status:500"
        SecRule TX:connector "@eq 3" "id:13,phase:2,pass,log,msg:'set by the connector'"
        SecRule ARGS:b "@streq 1" "id:14,phase:2,deny,status:403,nolog,tag:'quiet'"
        SecRule &TX:chained "@eq 1" "id:15,phase:3,pass,log,msg:'chained'"
        SecRule TX:high "@eq 1" "id:16,phase:5,pass,noauditlog,msg:'never reported'"
    "#;
    assert_eq!(reported(conf, "/?a=1", true, &[]), "3,6,10,15 -");
    assert_eq!(reported(conf, "/?a=0", true, &[]), "6 -");
    // Set by the connector, a key is tested as one a rule set.
    assert_eq!(reported(conf, "/?a=1", true, &[("Connector", "3"), ("missing", "")]), "3,10,13,15 -");
    // An intervention of a rule that reports nothing, taken or left
    // pending (the phases after it then end with their first rule).
    assert_eq!(reported(conf, "/?a=1&b=1", true, &[]), "3,6,10,15 403");
    assert_eq!(reported(conf, "/?a=0&b=1", false, &[]), "6 403");
}

/// With an intervention pending, a phase ends after the first rule it
/// comes to, also when that rule does not match.
#[test]
fn a_phase_that_starts_with_an_intervention() {
    let conf = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,deny,status:403,nolog"
        SecRule &TX:a "@eq 1" "id:2,phase:2,pass,nolog"
        SecAction "id:3,phase:2,nolog,status:404"
        SecAction "id:4,phase:3,pass,nolog,setvar:tx.a=1"
        SecAction "id:5,phase:3,nolog,status:404"
    "#;
    let rules = load(conf);
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    // The server does not take the intervention. Rule 2 ends the
    // phase: rule 3 does not change the status.
    t.process_request_body();
    assert_eq!(t.outcome.intervention.status(), Some(403));
    // The `pass` of rule 4 drops the intervention, and the phase goes
    // on: rule 5 sets a status.
    t.process_response_headers(200, "HTTP/1.1");
    assert_eq!(t.intervention(), None);
    assert_eq!(t.outcome.intervention.status(), Some(404));
    assert_eq!(t.collections.tx.get(b"a"), Some(&b"1"[..]));
}
