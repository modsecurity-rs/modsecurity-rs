//! The analysis on small rule sets, against the evaluation on generated
//! ones, and on OWASP CRS.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::*;
use crate::instance::ModSecurity;
use crate::rules_set::RulesBuilder;
use crate::test_support::rules_with_log;
use crate::transaction::Transaction;

impl Report {
    /// The report of the rule `id`.
    fn rule(&self, id: Id) -> Option<&RuleReport> {
        self.phases.iter().flat_map(|phase| &phase.rules).find(|report| report.rule.id == Some(id))
    }
}

fn rules(conf: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load(conf).unwrap_or_else(|e| panic!("{}: {conf}", e.message()));
    rules.build()
}

fn report(conf: &str) -> Report {
    analyze(&rules(conf))
}

/// An outcome in short: `kept`, `never`, `skipped`, or `always` with its
/// writes (`key=value`, `!key`) and its skip (`>MARKER`, `+N`).
fn show(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Kept => "kept".to_string(),
        Outcome::NeverMatches => "never".to_string(),
        Outcome::Skipped => "skipped".to_string(),
        Outcome::AlwaysMatches { writes, skip_after, skip, .. } => {
            let mut text = "always".to_string();
            for write in writes {
                let key = String::from_utf8_lossy(&write.key);
                match &write.value {
                    Some(value) => text += &format!(" {key}={}", String::from_utf8_lossy(value)),
                    None => text += &format!(" !{key}"),
                }
            }
            if let Some(marker) = skip_after {
                text += &format!(" >{marker}");
            }
            if *skip > 0 {
                text += &format!(" +{skip}");
            }
            text
        }
    }
}

/// The outcomes of the rules of `conf`, in the order they run, each as
/// `id: outcome`.
fn outcomes(conf: &str) -> Vec<String> {
    outcomes_of(&report(conf))
}

fn outcomes_of(report: &Report) -> Vec<String> {
    let rules = report.phases.iter().flat_map(|phase| &phase.rules);
    rules.map(|r| format!("{}: {}", r.rule.id.unwrap_or(0), show(&r.outcome))).collect()
}

/// What is known of `key` after the rules of `conf`: its value, `absent`
/// or `unknown`.
fn end(report: &Report, key: &str) -> String {
    match report.final_value(key.as_bytes()) {
        Value::Absent => "absent".to_string(),
        Value::Unknown => "unknown".to_string(),
        Value::Is(value) => String::from_utf8_lossy(&value).into_owned(),
    }
}

/// The outcome of a rule `id:2` that reads `target` with `operator`, after
/// a `SecAction` with the actions `before`.
fn decided(before: &str, target: &str, operator: &str) -> String {
    let conf = format!(
        "SecAction \"id:1,phase:1,pass,nolog{before}\"\n\
         SecRule {target} \"{operator}\" \"id:2,phase:1,pass,nolog\""
    );
    outcomes(&conf)[1].trim_start_matches("2: ").to_string()
}

#[test]
fn every_key_is_absent_at_the_start() {
    assert_eq!(
        outcomes(
            r#"
            SecRule &TX:x "@eq 0" "id:1,phase:1,pass,nolog,setvar:tx.x=5"
            SecRule &TX:x "@eq 0" "id:2,phase:1,pass,nolog,setvar:tx.x=6"
            SecRule TX:x "@eq 5" "id:3,phase:1,pass,nolog"
            SecRule TX:y "@eq 0" "id:4,phase:1,pass,nolog"
            SecRule &TX:X "@eq 1" "id:5,phase:1,pass,nolog"
            "#
        ),
        // An absent key has no value to compare (4); keys ignore case (5).
        ["1: always x=5", "2: never", "3: always", "4: never", "5: always"]
    );
}

#[test]
fn the_operators_that_decide() {
    for (operator, value, matches) in [
        ("@eq 3", "3", true),
        ("@eq 3", "4", false),
        ("@lt 3", "2", true),
        ("@lt 3", "3", false),
        ("@le 3", "3", true),
        ("@gt 3", "3", false),
        ("@ge 3", "3", true),
        ("!@ge 3", "3", false),
        ("@streq abc", "abc", true),
        ("@streq abc", "abd", false),
        ("!@streq abc", "abd", true),
        ("@within GET POST", "POST", true),
        ("@within GET POST", "PUT", false),
        ("@contains bc", "abcd", true),
        ("@beginsWith ab", "abcd", true),
        ("@beginsWith b", "abcd", false),
        ("@endsWith cd", "abcd", true),
        ("@rx ^a.c$", "abc", true),
        ("@rx ^a.c$", "abcd", false),
        ("!@rx ^a.c$", "abcd", true),
    ] {
        let expected = if matches { "always" } else { "never" };
        assert_eq!(decided(&format!(",setvar:tx.x={value}"), "TX:x", operator), expected, "{operator} on {value}");
    }
    // Other operators are not run, nor one whose parameter has a macro.
    for operator in ["@pm a b", "@detectSQLi", "@ipMatch 10.0.0.1", "@eq %{tx.x}", "@streq %{REQUEST_URI}"] {
        assert_eq!(decided(",setvar:tx.x=1", "TX:x", operator), "kept", "{operator}");
    }
}

#[test]
fn only_known_keys_of_tx_decide() {
    assert_eq!(decided(",setvar:tx.x=1", "TX:x", "@eq 1"), "always");
    assert_eq!(decided(",setvar:tx.x=1", "&TX:x", "@eq 1"), "always");
    assert_eq!(decided(",setvar:tx.x=1", "TX:x|TX:y", "@eq 1"), "always");
    assert_eq!(decided(",setvar:tx.x=1", "TX:y|TX:z", "@eq 1"), "never");
    for target in ["TX", "TX:/^x/", "&TX", "ARGS:x", "TX:x|ARGS", "TX:x|!TX:y", "REQUEST_URI"] {
        assert_eq!(decided(",setvar:tx.x=1", target, "@eq 1"), "kept", "{target}");
    }
    // The parser takes an excluded target out of the list: no target is left.
    assert_eq!(decided(",setvar:tx.x=1", "TX:x|!TX:x", "@eq 1"), "never");
    // The flags of a failed regular expression are never known.
    assert_eq!(decided(",setvar:tx.msc_pcre_error=0", "TX:MSC_PCRE_ERROR", "@eq 0"), "kept");
    assert_eq!(decided("", "&TX:MSC_PCRE_LIMITS_EXCEEDED", "@eq 0"), "kept");
}

#[test]
fn transformations_are_applied() {
    let conf = r#"
        SecDefaultAction "phase:1,pass,nolog,t:lowercase"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.x=ABC"
        SecRule TX:x "@streq abc" "id:2,phase:1,pass,nolog"
        SecRule TX:x "@streq abc" "id:3,phase:1,pass,nolog,t:none"
        SecRule TX:x "@eq 3" "id:4,phase:1,pass,nolog,t:none,t:length"
        SecRule &TX:x "@eq 1" "id:5,phase:1,pass,nolog,t:none,t:length"
        SecRule TX:x "@streq abc" "id:6,phase:1,pass,nolog,t:urlDecodeUni"
    "#;
    // The count is transformed too (5): its length is 1.
    assert_eq!(outcomes(conf), ["1: always x=ABC", "2: always", "3: never", "4: always", "5: always", "6: kept"]);
}

#[test]
fn setvar_as_the_engine_computes_it() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=+5,setvar:tx.a=+2,setvar:tx.b=-3,setvar:tx.c,setvar:tx.d=x7"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.d=+1,setvar:!tx.c,setvar:tx.e=9223372036854775807,setvar:tx.e=+1"
        SecAction "id:3,phase:1,pass,nolog,setvar:tx.f=%{tx.a},setvar:'tx.g=[%{tx.a}|%{tx.c}|%{TX.B}]',setvar:tx.a=-%{tx.a}"
        SecAction "id:4,phase:1,pass,nolog,setvar:tx.A=text,setvar:tx.a=+1"
    "#;
    assert_eq!(
        outcomes(conf),
        [
            // An absent key counts as 0.
            "1: always a=5 a=7 b=-3 c=1 d=x7",
            // So does a value that starts with no number; the result stops
            // at the end of the range.
            "2: always d=1 !c e=9223372036854775807 e=9223372036854775807",
            // A macro of an absent key gives nothing.
            "3: always f=7 g=[7||-3] a=0",
            "4: always A=text a=1",
        ]
    );
    let report = report(conf);
    assert_eq!(end(&report, "a"), "1");
    assert_eq!(end(&report, "c"), "absent");
    assert_eq!(end(&report, "G"), "[7||-3]");
}

#[test]
fn setvars_that_are_not_folded() {
    for set_var in [
        // A persistent collection.
        "setvar:ip.x=1",
        // Macros in the key, or of something else than a known key of TX.
        "setvar:tx.x_%{tx.a}=1",
        "setvar:tx.x=%{REQUEST_URI}",
        "setvar:tx.x=%{tx.unknown}",
        "setvar:tx.x=+%{tx.unknown}",
        "setvar:tx.unknown=+1",
    ] {
        let conf = format!(
            "SecRule ARGS \"@rx .\" \"id:1,phase:1,pass,nolog,setvar:tx.unknown=1\"\n\
             SecAction \"id:2,phase:1,pass,nolog,setvar:tx.a=1,{set_var}\""
        );
        assert_eq!(outcomes(&conf), ["1: kept", "2: kept"], "{set_var}");
    }
}

#[test]
fn a_setvar_runs_on_each_match() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=1,setvar:tx.b=1"
        SecRule TX:a|TX:b|TX:c|&TX:c "@lt 2" "id:2,phase:1,pass,nolog,setvar:tx.n=+1,setvar:tx.b=5"
        SecRule TX:n "@eq 2" "id:3,phase:1,pass,nolog"
    "#;
    // TX:b is read after the match of TX:a wrote it; TX:c has no value,
    // and its count matches.
    assert_eq!(outcomes(conf), ["1: always a=1 b=1", "2: always n=1 b=5 n=2 b=5", "3: always"]);
}

#[test]
fn a_kept_rule_makes_what_it_may_write_unknown() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.level=1,setvar:tx.other=1,setvar:tx.name_x=1,setvar:tx.0=a"
        SecRule REQUEST_URI "@beginsWith /admin" "id:2,phase:1,pass,nolog,setvar:tx.level=3"
        SecRule TX:level "@lt 2" "id:3,phase:1,pass,nolog"
        SecRule TX:other "@eq 1" "id:4,phase:1,pass,nolog"
        SecRule REQUEST_URI "@rx (a)" "id:5,phase:1,pass,nolog,setvar:tx.NAME_%{tx.1}=2,capture"
        SecRule TX:name_x "@eq 1" "id:6,phase:1,pass,nolog"
        SecRule TX:0 "@streq a" "id:7,phase:1,pass,nolog"
        SecRule &TX:name_other "@eq 0" "id:8,phase:1,pass,nolog"
        SecRule &TX:nam "@eq 0" "id:9,phase:1,pass,nolog"
        SecAction "id:10,phase:1,pass,nolog,setvar:tx.level=2"
        SecRule TX:level "@lt 2" "id:11,phase:1,pass,nolog"
    "#;
    assert_eq!(
        outcomes(conf),
        [
            "1: always level=1 other=1 name_x=1 0=a",
            "2: kept",
            // The paranoia level of one request: nothing that reads it is
            // decided.
            "3: kept",
            "4: always",
            "5: kept",
            // Every key that starts with the literal prefix of the key,
            // and what `capture` writes.
            "6: kept",
            "7: kept",
            "8: kept",
            "9: always",
            // Until a rule that always matches writes it again.
            "10: always level=2",
            "11: never",
        ]
    );

    // A key that starts with a macro is any key.
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=1"
        SecRule ARGS "@rx ." "id:2,phase:1,pass,nolog,setvar:tx.%{tx.a}=2"
        SecRule TX:a "@eq 1" "id:3,phase:1,pass,nolog"
        SecRule &TX:b "@eq 0" "id:4,phase:1,pass,nolog"
    "#;
    assert_eq!(outcomes(conf), ["1: always a=1", "2: kept", "3: kept", "4: kept"]);

    // A setvar of SecDefaultAction or of SecRuleUpdateActionById is the
    // rule's, and the ones of a chain's later rules count.
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=1,setvar:tx.b=1,setvar:tx.c=1"
        SecDefaultAction "phase:2,pass,nolog,setvar:tx.a=2"
        SecRule ARGS "@rx ." "id:2,phase:2,pass,nolog,chain"
            SecRule ARGS "@rx ." "setvar:tx.c=2"
        SecRuleUpdateActionById 2 "setvar:tx.b=2"
        SecRule TX:a "@eq 1" "id:3,phase:2,pass,nolog"
        SecRule TX:b "@eq 1" "id:4,phase:2,pass,nolog"
        SecRule TX:c "@eq 1" "id:5,phase:2,pass,nolog"
    "#;
    assert_eq!(outcomes(conf)[1..], ["2: kept", "3: kept", "4: kept", "5: kept"]);
}

#[test]
fn the_actions_of_a_rule_that_is_folded() {
    let always = |actions: &str| {
        let conf = format!("SecRule &TX:x \"@eq 0\" \"id:1,phase:1,{actions}\"");
        outcomes(&conf)[0].trim_start_matches("1: ").to_string()
    };
    assert_eq!(always("pass,nolog,tag:'a',msg:'m %{tx.x}',logdata:'d',ver:'1',rev:'2'"), "always");
    assert_eq!(always("pass,nolog,setvar:tx.y=1"), "always y=1");
    assert_eq!(always("nolog"), "always");
    // The last of `log` and `nolog` counts.
    assert_eq!(always("pass,log,nolog"), "always");
    assert_eq!(always("pass,nolog,log"), "kept");
    // `auditlog` and `noauditlog` are the audit log's switch alone: the
    // message is not reported only when the server log's is off too.
    assert_eq!(always("pass,nolog,auditlog"), "kept");
    assert_eq!(always("pass,noauditlog"), "kept");
    assert_eq!(always("pass,log,noauditlog"), "kept");
    assert_eq!(always("pass,auditlog,nolog"), "always");
    assert_eq!(always("pass,nolog,noauditlog"), "always");
    // Without either the rule may log.
    assert_eq!(always("pass"), "kept");
    assert_eq!(always("pass,msg:'m'"), "kept");
    for action in [
        "severity:2",
        "ctl:ruleEngine=Off",
        "ctl:ruleRemoveById=5",
        "setenv:a=b",
        "initcol:ip=%{REMOTE_ADDR}",
        "setsid:a",
        "setuid:a",
        "setrsc:a",
        "expirevar:ip.a=5",
        "sanitiseArg:a",
        "status:403",
        "capture",
        "multiMatch",
        "block",
        "allow",
        "deny",
        "drop",
        "redirect:http://x/",
        "setvar:ip.a=1",
        "setvar:tx.a%{tx.y}=1",
    ] {
        assert_eq!(always(&format!("pass,nolog,{action}")), "kept", "{action}");
    }
    // A rule that never matches runs none of them.
    let conf = "SecRule &TX:x \"@eq 1\" \"id:1,phase:1,deny,log,severity:2,ctl:ruleEngine=Off,capture,setvar:ip.a=1\"";
    assert_eq!(outcomes(conf), ["1: never"]);
    // But a negated operator that matches captures, and the rule does not
    // match: `TX:0` is written.
    let conf = r#"
        SecRule &TX:x "!@rx ^\d$" "id:1,phase:1,pass,nolog,capture"
        SecRule &TX:0 "@eq 0" "id:2,phase:1,pass,nolog"
        SecRule &TX:x "!@rx ^\d$" "id:3,phase:1,pass,nolog"
        SecRule &TX:x "!@rx ^x$" "id:4,phase:1,pass,nolog,capture"
    "#;
    assert_eq!(outcomes(conf), ["1: kept", "2: kept", "3: never", "4: kept"]);
}

#[test]
fn the_actions_the_rule_set_adds_count() {
    let conf = r#"
        SecDefaultAction "phase:1,log,auditlog,pass,setvar:tx.d=+1"
        SecDefaultAction "phase:2,nolog,pass,setenv:a=b"
        SecRule &TX:x "@eq 0" "id:1,phase:1,pass,nolog"
        SecRule &TX:x "@eq 0" "id:2,phase:1,pass,nolog,setvar:tx.u=%{tx.d}"
        SecRule &TX:x "@eq 0" "id:3,phase:1,pass,nolog"
        SecRule &TX:x "@eq 0" "id:4,phase:1,pass,nolog"
        SecRule &TX:x "@eq 0" "id:5,phase:1,pass"
        SecRule &TX:x "@eq 0" "id:6,phase:2,pass,nolog"
        SecRuleUpdateActionById 2 "setvar:tx.u=+10"
        SecRuleUpdateActionById 3 "log"
        SecRuleUpdateActionById 4 "severity:3"
    "#;
    assert_eq!(
        outcomes(conf),
        [
            "1: always d=1",
            // The default's setvar runs first, then the rule's, then the
            // update's.
            "2: always d=2 u=2 u=12",
            // The update's `log` runs before the rule's `nolog`.
            "3: always d=3",
            "4: kept",
            // The default's `log` is the rule's.
            "5: kept",
            "6: kept",
        ]
    );
}

/// An always matching rule says whether it has a `pass`: its own, the one
/// of `SecRuleUpdateActionById`, or none (a `pass` of `SecDefaultAction`
/// only runs for `block`).
#[test]
fn an_always_matching_rule_says_whether_it_passes() {
    let conf = r#"
        SecDefaultAction "phase:1,pass,nolog"
        SecAction "id:1,phase:1,pass,nolog"
        SecAction "id:2,phase:1,nolog"
        SecAction "id:3,phase:1,nolog"
        SecRule &TX:x "@eq 0" "id:4,phase:1,nolog,chain"
            SecRule &TX:x "@eq 0" "t:none"
        SecRuleUpdateActionById 3 "pass"
    "#;
    let report = report(conf);
    let passes = |id| match report.rule(id).unwrap().outcome {
        Outcome::AlwaysMatches { pass, .. } => pass,
        ref other => panic!("rule {id}: {other:?}"),
    };
    assert_eq!([1, 2, 3, 4].map(passes), [true, false, true, false]);
}

/// No transaction evaluates `Phase::Uri`: a `skipAfter` of the connection
/// phase whose marker is before it in the file is still pending in the
/// request headers phase.
#[test]
fn the_uri_phase_is_not_walked() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=1"
        SecMarker M
        SecAction "id:2,phase:0,pass,nolog,skipAfter:M"
        SecAction "id:3,phase:1,pass,nolog,setvar:tx.b=1"
    "#;
    let report = report(conf);
    assert_eq!(outcomes_of(&report), ["2: always >M", "1: skipped", "3: always b=1"]);
    assert_eq!(end(&report, "a"), "absent");

    let rules = rules(conf);
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    assert_eq!(t.collections.tx.get(b"a"), None);
    assert_eq!(t.collections.tx.get(b"b"), Some(&b"1"[..]));
}

#[test]
fn an_always_matching_skip_after() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.level=1"
        SecRule TX:level "@lt 2" "id:2,phase:1,pass,nolog,skipAfter:END"
        SecAction "id:3,phase:1,pass,nolog,setvar:tx.level=4"
        SecMarker OTHER
        SecRule ARGS "@rx ." "id:4,phase:1,deny,setvar:tx.a=1"
        SecMarker END
        SecRule TX:level "@eq 1" "id:5,phase:1,pass,nolog"
        SecRule &TX:a "@eq 0" "id:6,phase:1,pass,nolog"
    "#;
    let report = report(conf);
    // The state does not take what the skipped rules do.
    assert_eq!(
        outcomes_of(&report),
        ["1: always level=1", "2: always >END", "3: skipped", "4: skipped", "5: always", "6: always"]
    );
    assert_eq!(
        report.phases[Phase::RequestHeaders.index()].totals,
        Totals { kept: 0, never_matches: 0, always_matches: 4, skipped: 2, removed: 0 }
    );
    assert_eq!(report.totals().rules(), 6);
    let never_run: Vec<String> = report.lints.iter().map(Lint::to_string).collect();
    assert_eq!(never_run.len(), 2);
    assert!(
        never_run[0].starts_with("rule 3 (")
            && never_run[0].ends_with("is never evaluated: a rule before it always skips it")
    );
}

#[test]
fn a_skip_after_at_the_end_of_a_phase() {
    // The marker is in every phase: the skip goes on in the next one, up
    // to the marker.
    let conf = r#"
        SecMarker BEFORE
        SecAction "id:1,phase:1,pass,nolog,skipAfter:BEFORE"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=1"
        SecAction "id:3,phase:2,pass,nolog,setvar:tx.a=2"
        SecAction "id:4,phase:3,pass,nolog,setvar:tx.a=3"
        SecMarker LATER
        SecAction "id:5,phase:3,pass,nolog,setvar:tx.b=1"
    "#;
    // (The markers are where they were written among the rules of each
    // phase: BEFORE is the first step of phase 2.)
    assert_eq!(outcomes(conf), ["1: always >BEFORE", "2: skipped", "3: always a=2", "4: always a=3", "5: always b=1"]);

    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,skipAfter:LATER"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=1"
        SecAction "id:3,phase:2,pass,nolog,setvar:tx.a=2"
        SecMarker LATER
        SecAction "id:4,phase:2,pass,nolog,setvar:tx.b=1"
        SecAction "id:5,phase:3,pass,nolog,setvar:tx.c=1"
    "#;
    // LATER is the last step of phase 1 too: the skip ends there.
    assert_eq!(outcomes(conf), ["1: always >LATER", "2: skipped", "3: always a=2", "4: always b=1", "5: always c=1"]);

    // A marker that does not exist: the skip ends with its phase.
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,skipAfter:NOWHERE"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=1"
        SecAction "id:3,phase:2,pass,nolog,setvar:tx.a=2"
    "#;
    let report = report(conf);
    assert_eq!(outcomes_of(&report), ["1: always >NOWHERE", "2: skipped", "3: always a=2"]);
    let lints: Vec<String> = report.lints.iter().map(Lint::to_string).collect();
    assert!(
        lints
            .iter()
            .any(|l| l.starts_with("rule 1 (") && l.ends_with("skips after NOWHERE: there is no such SecMarker"))
    );
}

#[test]
fn skip_counts_the_rules_of_its_phase() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,skip:2"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=1"
        SecMarker M
        SecAction "id:3,phase:1,pass,nolog,setvar:tx.a=2"
        SecAction "id:4,phase:1,pass,nolog,setvar:tx.b=1"
        SecAction "id:5,phase:1,pass,nolog,skip:3"
        SecAction "id:6,phase:1,pass,nolog,setvar:tx.c=1"
        SecAction "id:7,phase:2,pass,nolog,setvar:tx.d=1"
        SecAction "id:8,phase:2,pass,nolog,skip:0"
        SecAction "id:9,phase:2,pass,nolog"
    "#;
    // A marker does not count, and a skip ends with its phase.
    assert_eq!(
        outcomes(conf),
        [
            "1: always +2",
            "2: skipped",
            "3: skipped",
            "4: always b=1",
            "5: always +3",
            "6: skipped",
            "7: always d=1",
            "8: always",
            "9: always"
        ]
    );

    // A rule that a directive removed does nothing, and is counted.
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,skip:2"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=1"
        SecAction "id:3,phase:1,pass,nolog,setvar:tx.a=2"
        SecAction "id:4,phase:1,pass,nolog,setvar:tx.a=3"
        SecAction "id:5,phase:1,pass,nolog,setvar:tx.b=3"
        SecRuleRemoveById 2 5
    "#;
    let report = report(conf);
    assert_eq!(outcomes_of(&report), ["1: always +2", "3: skipped", "4: always a=3"]);
    assert_eq!(report.totals().removed, 2);
    assert_eq!(end(&report, "b"), "absent");

    // With both, the marker comes first, then the count.
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,skip:1,skipAfter:M"
        SecAction "id:2,phase:1,pass,nolog"
        SecAction "id:3,phase:1,pass,nolog"
        SecMarker M
        SecAction "id:4,phase:1,pass,nolog"
        SecAction "id:5,phase:1,pass,nolog"
    "#;
    assert_eq!(outcomes(conf), ["1: always >M +1", "2: skipped", "3: skipped", "4: skipped", "5: always"]);
}

#[test]
fn a_kept_rule_that_may_skip() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=1,setvar:tx.b=1,setvar:tx.c=1"
        SecRule ARGS "@rx ." "id:2,phase:1,pass,nolog,skipAfter:END"
        SecRule TX:a "@eq 1" "id:3,phase:1,pass,nolog,setvar:tx.a=2,setvar:tx.b=1"
        SecRule TX:a "@eq 2" "id:4,phase:1,pass,nolog,setvar:!tx.c"
        SecMarker END
        SecRule TX:a "@eq 2" "id:5,phase:1,pass,nolog"
        SecRule TX:b "@eq 1" "id:6,phase:1,pass,nolog"
        SecRule &TX:c "@eq 1" "id:7,phase:1,pass,nolog"
    "#;
    assert_eq!(
        outcomes(conf),
        [
            "1: always a=1 b=1 c=1",
            "2: kept",
            // The rules up to the marker stay, with the state of "it did
            // not skip".
            "3: always a=2 b=1",
            "4: always !c",
            // At the marker a key is known when both ways agree.
            "5: kept",
            "6: always",
            "7: kept",
        ]
    );

    // The same with `skip`.
    let conf = r#"
        SecRule ARGS "@rx ." "id:1,phase:1,pass,nolog,skip:1"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=1"
        SecRule &TX:a "@eq 1" "id:3,phase:1,pass,nolog"
    "#;
    assert_eq!(outcomes(conf), ["1: kept", "2: always a=1", "3: kept"]);

    // A rule that always skips, inside what a kept rule may skip: the way
    // of the kept rule comes back at its marker, where the other is still
    // skipping.
    let conf = r#"
        SecRule ARGS "@rx ." "id:1,phase:1,pass,nolog,skipAfter:ONE"
        SecAction "id:2,phase:1,pass,nolog,skipAfter:TWO,setvar:tx.a=1"
        SecAction "id:3,phase:1,pass,nolog"
        SecMarker ONE
        SecRule &TX:a "@eq 0" "id:4,phase:1,pass,nolog,setvar:tx.b=1"
        SecMarker TWO
        SecRule &TX:a "@eq 0" "id:5,phase:1,pass,nolog"
        SecRule &TX:b "@eq 0" "id:6,phase:1,pass,nolog"
    "#;
    assert_eq!(outcomes(conf), ["1: kept", "2: always a=1 >TWO", "3: skipped", "4: always b=1", "5: kept", "6: kept"]);
}

#[test]
fn chains() {
    let chain = |first: &str, second: &str, third: &str| {
        let conf = format!(
            "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=1\"\n\
             SecRule {first},chain\"\n\
                 SecRule {second},chain\"\n\
                 SecRule {third}\"\n\
             SecRule &TX:n \"@eq 0\" \"id:3,phase:1,pass,nolog\""
        );
        outcomes(&conf)[1..].join(", ")
    };
    // A rule that matches, one that does not, and the same as the first
    // rule of the chain.
    let yes = "TX:a \"@eq 1\" \"t:none";
    let no = "TX:a \"@eq 2\" \"t:none";
    let first = |rule: &str, actions: &str| format!("{rule},id:2,phase:1,pass,nolog{actions}");
    let with = |rule: &str, action: &str| format!("{rule},{action}");

    // Every rule of the chain matches: the setvars of each run, in order,
    // each on what the ones before wrote.
    assert_eq!(
        chain(
            &first(yes, ",setvar:tx.a=+1"),
            "TX:a \"@eq 2\" \"setvar:tx.a=+1",
            "TX:a \"@eq 3\" \"setvar:tx.n=%{tx.a}"
        ),
        "2: always a=2 a=3 n=3, 3: never"
    );
    assert_eq!(chain(&first(yes, ""), yes, &with(yes, "skipAfter:X")), "2: always >X, 3: skipped");
    // The first does not match: nothing runs.
    assert_eq!(chain(&first(no, ",setvar:tx.n=1"), &with(yes, "setvar:tx.n=1"), yes), "2: never, 3: always");
    // A later one does not match, and none before it wrote anything.
    assert_eq!(chain(&first(yes, ""), yes, &with(no, "setvar:tx.n=1")), "2: never, 3: always");
    // A later one does not match after a setvar ran: the rule stays.
    assert_eq!(chain(&first(yes, ",setvar:tx.n=1"), no, yes), "2: kept, 3: kept");
    assert_eq!(chain(&first(yes, ""), &with(yes, "setvar:tx.n=1"), no), "2: kept, 3: kept");
    // A rule of the chain that is not decided.
    assert_eq!(chain(&first(yes, ""), "ARGS \"@rx .\" \"setvar:tx.n=1", yes), "2: kept, 3: kept");
    assert_eq!(chain(&first(yes, ""), yes, &with(yes, "setenv:a=b")), "2: kept, 3: always");
    assert_eq!(chain(&first(yes, ""), yes, &with(yes, "capture")), "2: kept, 3: always");

    // A chain that no rule continues does not match.
    let conf = "SecRule &TX:a \"@eq 0\" \"id:1,phase:1,pass,nolog,chain\"";
    let report = report(conf);
    assert_eq!(outcomes_of(&report), ["1: never"]);
    assert!(report.lints.iter().any(|lint| matches!(lint, Lint::OpenChain { rule } if rule.id == Some(1))));
}

#[cfg(feature = "lua")]
#[test]
fn lua_may_write_any_key() {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/test-cases/data/match.lua");
    let script = script.to_str().unwrap();
    for lua in [
        format!("SecRuleScript {script} \"id:2,phase:1,pass,nolog\""),
        format!("SecRule ARGS \"@rx .\" \"id:2,phase:1,pass,nolog,exec:{script}\""),
        format!("SecRule FILES_TMPNAMES \"@inspectFile {script}\" \"id:2,phase:1,pass,nolog\""),
    ] {
        let conf = format!(
            "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=1\"\n\
             SecRule TX:a \"@eq 1\" \"id:10,phase:1,pass,nolog\"\n\
             {lua}\n\
             SecRule TX:a \"@eq 1\" \"id:3,phase:1,pass,nolog\"\n\
             SecRule &TX:b \"@eq 0\" \"id:4,phase:1,pass,nolog\"\n\
             SecAction \"id:5,phase:1,pass,nolog,setvar:tx.a=2\"\n\
             SecRule TX:a \"@eq 2\" \"id:6,phase:1,pass,nolog\""
        );
        let report = report(&conf);
        assert_eq!(
            outcomes_of(&report),
            ["1: always a=1", "10: always", "2: kept", "3: kept", "4: kept", "5: always a=2", "6: always"],
            "{lua}"
        );
        // No key is "never written" with a script.
        assert!(!report.lints.iter().any(|lint| matches!(lint, Lint::UnwrittenTx { .. })));
    }
}

#[test]
fn allow_ends_what_is_known() {
    for allow in ["allow", "allow:phase", "allow:request"] {
        let conf = format!(
            "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=1\"\n\
             SecRule ARGS \"@rx .\" \"id:2,phase:1,{allow},nolog\"\n\
             SecAction \"id:3,phase:1,pass,nolog,skipAfter:END,setvar:tx.b=1\"\n\
             SecRule TX:a \"@eq 1\" \"id:4,phase:2,pass,nolog\"\n\
             SecMarker END\n\
             SecRule TX:b \"@eq 1\" \"id:5,phase:2,pass,nolog\"\n\
             SecAction \"id:6,phase:5,pass,nolog\""
        );
        // Rule 3 is not evaluated when rule 2 allows: rule 4 then runs,
        // and TX:b is not set.
        assert_eq!(
            outcomes(&conf),
            ["1: always a=1", "2: kept", "3: always b=1 >END", "4: kept", "5: kept", "6: always"]
        );
    }
    // `block` with a default of `allow`.
    let conf = r#"
        SecDefaultAction "phase:1,allow,nolog"
        SecRule ARGS "@rx ." "id:1,phase:1,block"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=1"
        SecRule TX:a "@eq 1" "id:3,phase:1,pass,nolog"
    "#;
    assert_eq!(outcomes(conf), ["1: kept", "2: always a=1", "3: kept"]);
}

#[test]
fn a_phase_that_may_end_early() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=1,setvar:tx.b=1"
        SecRule ARGS "@rx ." "id:2,phase:1,deny,nolog,skipAfter:END"
        SecAction "id:3,phase:1,pass,nolog,setvar:tx.a=2"
        SecRule TX:a "@eq 2" "id:4,phase:1,pass,nolog"
        SecRule TX:a "@eq 2" "id:5,phase:2,pass,nolog"
        SecRule TX:b "@eq 1" "id:6,phase:2,pass,nolog"
        SecMarker END
        SecRule TX:b "@eq 1" "id:7,phase:2,pass,nolog"
    "#;
    // In the phase, a rule that runs has seen the ones before it (4). The
    // next phase may follow the deny (5), and then skips to its marker:
    // rule 6 always matches when it is evaluated.
    assert_eq!(
        outcomes(conf),
        ["1: always a=1 b=1", "2: kept", "3: always a=2", "4: always", "5: kept", "6: always", "7: always"]
    );

    // Without a rule that may disrupt, the request headers phase runs to
    // its end; the later ones may end at any rule (a body limit that
    // rejects, or the intervention of an earlier phase).
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=1"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=2"
        SecRule TX:a "@eq 2" "id:3,phase:2,pass,nolog,setvar:tx.b=1"
        SecAction "id:4,phase:2,pass,nolog,setvar:tx.b=2,setvar:tx.c=1"
        SecRule TX:b "@eq 2" "id:5,phase:2,pass,nolog"
        SecRule TX:a "@eq 2" "id:6,phase:3,pass,nolog"
        SecRule TX:b "@eq 2" "id:7,phase:3,pass,nolog"
        SecRule &TX:c "@eq 1" "id:8,phase:3,pass,nolog"
    "#;
    assert_eq!(
        outcomes(conf),
        [
            "1: always a=1",
            "2: always a=2",
            "3: always b=1",
            "4: always b=2 c=1",
            "5: always",
            "6: always",
            "7: kept",
            "8: kept"
        ]
    );

    // `block` disrupts as SecDefaultAction says.
    let conf = r#"
        SecDefaultAction "phase:1,deny,nolog"
        SecRule ARGS "@rx ." "id:1,phase:1,block"
        SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=1"
        SecRule TX:a "@eq 1" "id:3,phase:1,pass,nolog"
        SecRule TX:a "@eq 1" "id:4,phase:2,pass,nolog"
    "#;
    assert_eq!(outcomes(conf), ["1: kept", "2: always a=1", "3: always", "4: kept"]);
}

#[test]
fn rules_a_ctl_action_may_remove() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=1"
        SecRule TX:a "@eq 1" "id:2,phase:1,pass,nolog,setvar:tx.b=1"
        SecRule ARGS "@rx ." "id:3,phase:1,pass,nolog,ctl:ruleRemoveById=2,ctl:ruleRemoveById=5-6"
        SecRule TX:b "@eq 1" "id:4,phase:1,pass,nolog"
        SecRule TX:a "@eq 1" "id:5,phase:1,pass,nolog,setvar:tx.c=1,setvar:tx.a=1"
        SecRule &TX:c "@eq 1" "id:6,phase:1,pass,nolog,skipAfter:END"
        SecRule &TX:c "@eq 1" "id:7,phase:1,pass,nolog"
        SecRule TX:a "@eq 1" "id:8,phase:1,pass,nolog"
        SecRule TX:a "@eq 2" "id:9,phase:1,pass,nolog,setvar:tx.c=5"
        SecMarker END
        SecRule TX:a "@eq 2" "id:10,phase:1,pass,nolog"
        SecRuleRemoveById 10
        SecRule TX:a "@eq 2" "id:11,phase:1,pass,nolog,ctl:ruleRemoveById=1-100"
        SecRule TX:a "@eq 1" "id:12,phase:1,pass,nolog,setvar:tx.d=1"
    "#;
    let report = report(conf);
    assert_eq!(
        outcomes_of(&report),
        [
            "1: always a=1",
            // It runs before the rule that may remove it.
            "2: always b=1",
            "3: kept",
            "4: always",
            // It is evaluated or not: TX:c is set or not after it, and
            // TX:a is 1 both ways.
            "5: always c=1 a=1",
            // TX:c is not known here.
            "6: kept",
            "7: kept",
            "8: always",
            // A rule that never matches may as well be removed.
            "9: never",
            // The ctl of a rule that never matches removes nothing.
            "11: never",
            "12: always d=1",
        ]
    );
    let removable = |id| report.rule(id).unwrap().removable;
    assert!(!removable(2) && !removable(4) && removable(5) && removable(6) && !removable(7) && !removable(12));
    assert_eq!(end(&report, "d"), "1");

    // A rule that is removed always skips, or it does not skip: the rules
    // it skips stay, unless what removes it removes them.
    let conf = r#"
        SecRule ARGS "@rx ." "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=crs"
        SecRule &TX:a "@eq 0" "id:2,phase:1,pass,nolog,tag:'crs',skipAfter:END"
        SecAction "id:3,phase:1,pass,nolog,tag:'crs',setvar:tx.a=1"
        SecAction "id:4,phase:1,pass,nolog,tag:'other',tag:'crs',setvar:tx.a=1"
        SecAction "id:5,phase:1,pass,nolog,tag:'other',setvar:tx.b=1"
        SecAction "id:6,phase:1,pass,nolog,tag:'crs%{tx.x}',setvar:tx.c=1"
        SecAction "id:7,phase:1,pass,nolog,tag:'crs',setvar:tx.d=1"
        SecMarker END
        SecRule &TX:a "@eq 0" "id:8,phase:1,pass,nolog"
        SecRule &TX:b "@eq 0" "id:9,phase:1,pass,nolog"
        SecRule &TX:d "@eq 0" "id:10,phase:1,pass,nolog"
    "#;
    let report = analyze(&rules(conf));
    assert_eq!(
        outcomes_of(&report),
        [
            "1: kept",
            "2: always >END",
            // Skipped by rule 2, or removed with it.
            "3: skipped",
            "4: skipped",
            // Not removed with rule 2: it runs when rule 2 is removed.
            "5: always b=1",
            // A tag with a macro may be the removed one: evaluated or not.
            "6: always c=1",
            // Still only reached when the removal ran, as rule 3.
            "7: skipped",
            "8: always",
            "9: kept",
            "10: always",
        ]
    );
    assert!(report.rule(2).unwrap().removable && report.rule(6).unwrap().removable);
    assert!(!report.rule(5).unwrap().removable);

    // Removing a TX target of a rule changes what it reads.
    for ctl in ["ruleRemoveTargetById=2;TX:a", "ruleRemoveTargetByTag=t;tx:a"] {
        let conf = format!(
            "SecRule ARGS \"@rx .\" \"id:1,phase:1,pass,nolog,ctl:{ctl}\"\n\
             SecRule &TX:a \"@eq 0\" \"id:2,phase:1,pass,nolog,tag:'t'\"\n\
             SecRule &TX:a \"@eq 0\" \"id:3,phase:1,pass,nolog\""
        );
        assert_eq!(outcomes(&conf), ["1: kept", "2: kept", "3: always"], "{ctl}");
    }
    // Another target does not.
    let conf = "SecRule ARGS \"@rx .\" \"id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS:a\"\n\
                SecRule &TX:a \"@eq 0\" \"id:2,phase:1,pass,nolog\"";
    assert_eq!(outcomes(conf), ["1: kept", "2: always"]);
}

#[test]
fn tx_keys_read_and_never_written() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.set=1,setvar:tx.name_%{tx.macro}=1"
        SecRule TX:set|TX:Missing|&TX:name_x|TX:0|TX:MSC_PCRE_ERROR "@eq 1" "id:2,phase:1,pass,nolog"
        SecRule ARGS "@streq %{tx.param}" "id:3,phase:1,pass,msg:'%{tx.missing} %{tx.SET}',logdata:'%{tx.data}'"
        SecRule ARGS "@rx ." "id:4,phase:1,pass,setvar:tx.set=%{tx.value},chain"
            SecRule TX:chained "@eq 1" "tag:'%{tx.tag}'"
    "#;
    let lints: Vec<(String, Option<Id>, usize)> = report(conf)
        .lints
        .into_iter()
        .filter_map(|lint| match lint {
            Lint::UnwrittenTx { key, rule, readers } => Some((key, rule.id, readers)),
            _ => None,
        })
        .collect();
    let expected = [
        ("macro", 1, 1),
        ("Missing", 2, 2),
        ("param", 3, 1),
        ("data", 3, 1),
        ("value", 4, 1),
        ("chained", 4, 1),
        ("tag", 4, 1),
    ];
    assert_eq!(lints, expected.map(|(key, id, readers)| (key.to_string(), Some(id), readers)));
    let text = report(conf).lints.iter().map(Lint::to_string).collect::<Vec<_>>().join("\n");
    assert!(text.contains("TX:Missing is read and no rule writes it: rule 2 ("), "{text}");
    assert!(text.contains(") and 1 more"), "{text}");
}

#[test]
fn the_state_joins() {
    let mut a = TxState::default();
    a.set(b"Same", Value::Is(b"1".to_vec()));
    a.set(b"differs", Value::Is(b"1".to_vec()));
    a.set(b"only_a", Value::Is(b"1".to_vec()));
    a.set(b"pre_a", Value::Is(b"1".to_vec()));
    a.set(b"gone", Value::Absent);
    let mut b = TxState::default();
    b.set(b"same", Value::Is(b"1".to_vec()));
    b.set(b"differs", Value::Is(b"2".to_vec()));
    b.set(b"gone", Value::Is(b"2".to_vec()));
    b.forget_prefix(b"PRE_");
    b.set(b"pre_b", Value::Is(b"1".to_vec()));
    a.join(&b);
    assert_eq!(a.get(b"SAME"), Value::Is(b"1".to_vec()));
    for key in ["differs", "only_a", "gone", "pre_a", "pre_b", "pre_other"] {
        assert_eq!(a.get(key.as_bytes()), Value::Unknown, "{key}");
    }
    assert_eq!(a.get(b"other"), Value::Absent);
    // Joining is the same both ways.
    let mut c = TxState::default();
    c.forget_prefix(b"");
    let mut d = a.clone();
    d.join(&c);
    c.join(&a);
    for key in ["same", "other", "pre_a"] {
        assert_eq!(c.get(key.as_bytes()), Value::Unknown);
        assert_eq!(d.get(key.as_bytes()), Value::Unknown);
    }
}

// ---------------------------------------------------------------------
// The analysis against the evaluation, on generated rule sets
// ---------------------------------------------------------------------

/// Numbers for the generated rule sets: those of a seed are always the
/// same.
pub(crate) struct Random(rand::rngs::StdRng);

impl Random {
    pub(crate) fn new(seed: u64) -> Self {
        Random(rand::SeedableRng::seed_from_u64(seed))
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        rand::Rng::random_range(&mut self.0, 0..n)
    }

    pub(crate) fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    pub(crate) fn pick<'a>(&mut self, of: &[&'a str]) -> &'a str {
        of[self.below(of.len())]
    }
}

const KEYS: [&str; 4] = ["a", "b", "c", "d"];
/// The keys whose value at the end is compared: the ones the rules name,
/// and one that `capture` writes.
const KEYS_AT_THE_END: [&str; 5] = ["a", "b", "c", "d", "0"];
const MARKERS: [&str; 3] = ["M1", "M2", "M3"];

/// A generated rule set, with the id of each rule and how many `SecRule`s
/// its chain has (0 for a `SecAction`).
pub(crate) struct Generated {
    pub(crate) conf: String,
    rules: Vec<(Id, usize)>,
}

fn operator(random: &mut Random) -> String {
    let negation = if random.chance(20) { "!" } else { "" };
    let operator = match random.below(11) {
        0 => format!("@eq {}", random.below(4)),
        1 => format!("@lt {}", random.below(4)),
        2 => format!("@le {}", random.below(4)),
        3 => format!("@gt {}", random.below(4)),
        4 => format!("@ge {}", random.below(4)),
        5 => format!("@streq {}", random.pick(&["0", "1", "2", "x1y"])),
        6 => format!("@contains {}", random.pick(&["1", "x", "-"])),
        7 => format!("@beginsWith {}", random.pick(&["1", "x", "-"])),
        8 => format!("@endsWith {}", random.pick(&["1", "y", "2"])),
        9 => "@within 1 2 x1y".to_string(),
        _ => format!("@rx {}", random.pick(&["^[12]$", "^-?\\d+$", "x.y", "^$"])),
    };
    format!("{negation}{operator}")
}

fn set_var(random: &mut Random) -> String {
    let key = random.pick(&KEYS);
    let other = random.pick(&KEYS);
    let n = random.below(4);
    match random.below(40) {
        0..=11 => format!("setvar:tx.{key}={n}"),
        12..=16 => format!("setvar:tx.{key}=+{n}"),
        17..=18 => format!("setvar:tx.{key}=-{n}"),
        19..=20 => format!("setvar:tx.{key}"),
        21..=24 => format!("setvar:!tx.{key}"),
        25..=29 => format!("setvar:tx.{key}=%{{tx.{other}}}"),
        30..=31 => format!("setvar:tx.{key}=x%{{tx.{other}}}y"),
        32..=33 => format!("setvar:tx.{key}=+%{{tx.{other}}}"),
        34..=35 => format!("setvar:tx.{}=x", key.to_ascii_uppercase()),
        // A key with a macro: `a` followed by nothing or by a value.
        36..=37 => format!("setvar:tx.{key}%{{tx.{other}}}=7"),
        38 => format!("setvar:tx.%{{tx.{other}}}=8"),
        _ => format!("setvar:tx.{key}=%{{ARGS.x}}"),
    }
}

/// The targets, the operator and the first actions of a `SecRule`: one
/// that reads TX, or (`of_request`) one that depends on the request.
fn condition(random: &mut Random, of_request: bool) -> String {
    if of_request {
        return "ARGS:x \"@streq 1\" \"".to_string();
    }
    let target = |random: &mut Random| format!("{}TX:{}", if random.chance(30) { "&" } else { "" }, random.pick(&KEYS));
    let mut targets = target(random);
    if random.chance(20) {
        targets += &format!("|{}", target(random));
    }
    if random.chance(5) {
        targets += &format!("|!TX:{}", random.pick(&KEYS));
    }
    let transformation = match random.below(12) {
        0 => "t:length,",
        1 => "t:none,",
        _ => "",
    };
    format!("{targets} \"{}\" \"{transformation}", operator(random))
}

pub(crate) fn generate(seed: u64) -> Generated {
    let mut random = Random::new(seed);
    let random = &mut random;
    let mut conf = "SecRuleEngine On\n".to_string();
    let mut rules = Vec::new();
    if random.chance(15) {
        let phase = 1 + random.below(2);
        let disruptive = random.pick(&["pass", "pass", "deny,status:403", "allow:phase"]);
        conf += &format!("SecDefaultAction \"phase:{phase},{disruptive},log,{}\"\n", set_var(random));
    }
    let count = 4 + random.below(12);
    for n in 0..count {
        if random.chance(12) {
            conf += &format!("SecMarker {}\n", random.pick(&MARKERS));
            continue;
        }
        let id = 100 + n as Id;
        let phase = random.below(6);
        let of_request = random.chance(10);
        let mut actions = format!("id:{id},phase:{phase}");
        actions += match (of_request, random.below(20)) {
            (true, 0..=2) => ",deny,status:403,nolog",
            // The status is the one a `status` action left pending.
            (true, 3) => ",deny,log,noauditlog",
            (true, 4) => ",allow,nolog",
            (true, 5) => ",allow:phase,nolog",
            (true, 6) => ",allow:request,nolog",
            (false, 0) => match random.below(4) {
                0 => ",pass,log",
                1 => ",pass",
                2 => ",deny,status:403,nolog",
                _ => ",block,nolog,auditlog",
            },
            // A status stays pending, until a `pass` drops it (the rule's
            // own would).
            (_, 7) => ",nolog,status:404",
            // Without `pass`, a pending status stays.
            (false, 8) => ",nolog",
            _ => ",pass,nolog",
        };
        for _ in 0..random.below(3) {
            actions += &format!(",{}", set_var(random));
        }
        if random.chance(25) {
            actions += &format!(",skipAfter:{}", random.pick(&["M1", "M2", "M3", "NOWHERE"]));
        }
        if random.chance(10) {
            actions += &format!(",skip:{}", random.below(4));
        }
        if random.chance(15) {
            actions += ",tag:'t1'";
        }
        // Names the record of a collection, on every match of the rule.
        if random.chance(5) {
            actions +=
                random.pick(&[",initcol:ip=generated", ",setsid:generated", ",setuid:generated", ",setrsc:generated"]);
        }
        match random.below(60) {
            0 => actions += &format!(",ctl:ruleRemoveById={}", 100 + random.below(count)),
            1 => actions += &format!(",ctl:ruleRemoveById={}-{}", 100 + random.below(count), 100 + count),
            2 | 6 => actions += ",ctl:ruleRemoveByTag=t1",
            3 => {
                actions += &format!(",ctl:ruleRemoveTargetById={};TX:{}", 100 + random.below(count), random.pick(&KEYS))
            }
            4 => actions += ",capture",
            5 => actions += ",severity:5",
            7 => actions += ",ctl:ruleEngine=DetectionOnly",
            8 => actions += ",ctl:ruleEngine=On",
            _ => {}
        }
        if !of_request && random.chance(25) {
            conf += &format!("SecAction \"{actions}\"\n");
            rules.push((id, 0));
            continue;
        }
        let mut links = 1;
        let mut rule = format!("SecRule {}{actions}", condition(random, of_request));
        while links < 3 && random.chance(20) {
            let of_request = random.chance(8);
            let mut actions = "t:none".to_string();
            if random.chance(40) {
                actions += &format!(",{}", set_var(random));
            }
            if random.chance(10) {
                actions += &format!(",skipAfter:{}", random.pick(&MARKERS));
            }
            rule += &format!(",chain\"\n    SecRule {}{actions}", condition(random, of_request));
            links += 1;
        }
        conf += &format!("{rule}\"\n");
        rules.push((id, links));
    }
    if random.chance(8) {
        conf += &format!("SecRuleRemoveById {}\n", 100 + random.below(count));
    }
    if random.chance(8) {
        conf += &format!("SecRuleUpdateActionById {} \"{}\"\n", 100 + random.below(count), set_var(random));
    }
    Generated { conf, rules }
}

/// The seeds of the generated rule sets of a test: `default` of them, or
/// the ones of `GENERATED_SEEDS=first..last`, to run more than the suite
/// does.
pub(crate) fn seeds(default: u64) -> std::ops::Range<u64> {
    match std::env::var("GENERATED_SEEDS") {
        Ok(range) => {
            let (first, last) = range.split_once("..").expect("GENERATED_SEEDS=first..last");
            first.parse().expect("a number")..last.parse().expect("a number")
        }
        Err(_) => 0..default,
    }
}

/// What a transaction did with the rules of a generated rule set: the ones
/// it evaluated, the ones that matched, and its `TX` at the end.
struct Run {
    evaluated: BTreeSet<Id>,
    matched: BTreeSet<Id>,
    tx: BTreeMap<&'static str, Option<Vec<u8>>>,
}

/// Runs every phase of a request for `uri` through the rules. With
/// `takes_interventions`, the intervention is taken after each phase, as a
/// server does; otherwise it stays pending for the next phases.
fn run(generated: &Generated, uri: &str, takes_interventions: bool) -> Run {
    let (mut rules, log) = rules_with_log();
    rules.load(&generated.conf).unwrap_or_else(|e| panic!("{}: {}", e.message(), generated.conf));
    let ms = ModSecurity::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    let mut phases: [&dyn Fn(&mut Transaction<'_>); 7] = [
        &|t| t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80),
        &|t| t.process_uri(uri.as_bytes(), b"GET", b"1.1"),
        &|t| t.process_request_headers(),
        &|t| t.process_request_body(),
        &|t| t.process_response_headers(200, "HTTP/1.1"),
        &|t| t.process_response_body(),
        &|t| t.process_logging(),
    ];
    for phase in &mut phases {
        phase(&mut t);
        if takes_interventions {
            t.intervention();
        }
    }
    let tx =
        KEYS_AT_THE_END.iter().map(|&key| (key, t.collections.tx.get(key.as_bytes()).map(<[u8]>::to_vec))).collect();

    // The debug log, rule by rule: "(Rule: N) Executing ..." starts the
    // evaluation of the rule N (0 for a chained rule), "Rule returned 1."
    // is a match of a `SecRule`, and "Matched vars cleaned." ends it.
    let links: BTreeMap<Id, usize> = generated.rules.iter().copied().collect();
    let (mut evaluated, mut matched) = (BTreeSet::new(), BTreeSet::new());
    let mut current: Option<(Id, usize)> = None;
    for line in log.messages() {
        if let Some(rest) = line.strip_prefix("(Rule: ") {
            let id: Id = rest.split(')').next().unwrap().parse().unwrap();
            if id != 0 {
                evaluated.insert(id);
                current = Some((id, 0));
            }
        } else if line == "Rule returned 1." {
            current.as_mut().expect("in a rule").1 += 1;
        } else if line == "Matched vars cleaned."
            && let Some((id, matches)) = current.take()
            && matches == links[&id]
        {
            matched.insert(id);
        }
    }
    Run { evaluated, matched, tx }
}

/// On generated rule sets, what the analysis says is what transactions do:
/// a rule that never matches or is never evaluated does not match, a rule
/// that always matches does when it is evaluated, and the `TX` values the
/// analysis knows at the end are the transaction's.
#[test]
fn the_analysis_agrees_with_the_evaluation() {
    let (mut always, mut always_evaluated, mut never, mut skipped, mut kept, mut known) = (0, 0, 0, 0, 0, 0);
    for seed in seeds(2000) {
        let generated = generate(seed);
        let conf = &generated.conf;
        let report = analyze(&rules(conf));
        for (uri, takes_interventions) in [("/?x=1", false), ("/?x=1", true), ("/?x=0", false)] {
            let run = run(&generated, uri, takes_interventions);
            for rule in report.phases.iter().flat_map(|phase| &phase.rules) {
                let id = rule.rule.id.unwrap();
                let context = format!("seed {seed}, {uri}, rule {id}: {}\n{conf}", show(&rule.outcome));
                match &rule.outcome {
                    Outcome::Kept => kept += 1,
                    Outcome::Skipped => {
                        skipped += 1;
                        assert!(!run.evaluated.contains(&id), "{context}");
                    }
                    Outcome::NeverMatches => {
                        never += 1;
                        assert!(!run.matched.contains(&id), "{context}");
                    }
                    Outcome::AlwaysMatches { .. } => {
                        always += 1;
                        always_evaluated += usize::from(run.evaluated.contains(&id));
                        assert_eq!(run.evaluated.contains(&id), run.matched.contains(&id), "{context}");
                    }
                }
            }
            for key in KEYS_AT_THE_END {
                let context = format!("seed {seed}, {uri}, TX:{key}\n{conf}");
                match report.final_value(key.as_bytes()) {
                    Value::Unknown => continue,
                    Value::Absent => assert_eq!(run.tx[key], None, "{context}"),
                    Value::Is(value) => assert_eq!(run.tx[key].as_ref(), Some(&value), "{context}"),
                }
                known += 1;
            }
        }
    }
    // The rule sets are worth the test: each outcome is common, most
    // always matching rules are evaluated, and keys are known at the end.
    println!(
        "always {always} (evaluated {always_evaluated}), never {never}, skipped {skipped}, kept {kept}; keys known at the end {known}"
    );
    assert!(always > 2000 && always_evaluated > always / 2 && never > 1000 && skipped > 500 && kept > 2000);
    assert!(known > 1000);
}

// ---------------------------------------------------------------------
// OWASP CRS
// ---------------------------------------------------------------------

/// `CRS_DIR`: an OWASP CRS checkout.
fn crs_dir() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("CRS_DIR")?);
    dir.join("rules").is_dir().then_some(dir)
}

/// CRS with its stock setup, and `after_setup` between the setup and the
/// rules.
fn crs(dir: &std::path::Path, after_setup: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load_file(&dir.join("crs-setup.conf.example")).unwrap();
    rules.load(after_setup).unwrap();
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir.join("rules")).unwrap().map(|e| e.unwrap().path()).collect();
    files.retain(|path| path.extension().is_some_and(|e| e == "conf"));
    files.sort();
    for file in files {
        rules.load_file(&file).unwrap_or_else(|e| panic!("{}: {}", file.display(), e.message()));
    }
    rules.build()
}

/// The outcomes of two kinds of rules of CRS: the paranoia level checks
/// (`SecRule TX:DETECTION_PARANOIA_LEVEL "@lt N" "...,skipAfter:..."`) and
/// the defaults of `REQUEST-901-INITIALIZATION.conf`
/// (`SecRule &TX:x "@eq 0" "...,setvar:tx.x=..."`).
#[derive(Debug, Default)]
struct CrsCounts {
    checks: Totals,
    defaults: Totals,
    /// The rules that are never evaluated, counting each rule of a chain
    /// (the totals count a chain once).
    skipped_with_chained: usize,
}

fn crs_counts(rules: &Rules, report: &Report) -> CrsCounts {
    let mut counts = CrsCounts::default();
    let mut reports = report.phases.iter().flat_map(|phase| &phase.rules);
    for step in Phase::ALL.iter().flat_map(|&phase| rules.plan().for_phase(phase)) {
        let Step::Rule { rule, chain } = step else { continue };
        let rule = &**rule;
        let report = reports.next().unwrap();
        assert_eq!(report.rule, RuleRef::of(rule));
        if report.outcome == Outcome::Skipped {
            counts.skipped_with_chained += chain.len();
        }
        let Some(first) = rule.as_sec_rule().map(|r| &r.variables[0]) else { continue };
        let effects = Effects::of(&links(rule, chain));
        match first.tx_read() {
            Some(TxRead::Value(key))
                if key.eq_ignore_ascii_case("detection_paranoia_level") && effects.skip_after.is_some() =>
            {
                counts.checks.count(&report.outcome)
            }
            Some(TxRead::Count(_))
                if rule.file_name().contains("REQUEST-901-") && !rule.actions().set_vars().is_empty() =>
            {
                counts.defaults.count(&report.outcome)
            }
            _ => {}
        }
    }
    counts
}

/// What the analysis finds in OWASP CRS at paranoia level 1 (the stock
/// setup) and 4, against what a reading of the rules by hand found
/// (`docs/load-time-specialization.md`). Run with `CRS_DIR` set and
/// `--nocapture` for the totals.
#[test]
fn owasp_crs() {
    let Some(dir) = crs_dir() else {
        eprintln!("CRS_DIR is not set: not analysing OWASP CRS");
        return;
    };
    let level_4 = "SecAction \"id:900000,phase:1,pass,t:none,nolog,\
                   setvar:tx.blocking_paranoia_level=4,setvar:tx.detection_paranoia_level=4\"";
    let mut counts = Vec::new();
    for (level, after_setup) in [(1, ""), (4, level_4)] {
        let rules = crs(&dir, after_setup);
        let report = analyze(&rules);
        let of = crs_counts(&rules, &report);
        println!("OWASP CRS at paranoia level {level}");
        print!("{report}");
        println!("paranoia level checks: {}", of.checks);
        println!("defaults of REQUEST-901: {}", of.defaults);
        println!("never evaluated, counting the rules of chains: {}\n", of.skipped_with_chained);
        assert_eq!(report.final_value(b"detection_paranoia_level"), Value::Is(level.to_string().into_bytes()));
        counts.push((report.totals(), of));
    }

    // Level 1: of the 176 checks, the 44 `@lt 1` never match and the 44
    // `@lt 2` always do; the other 88 are among the rules those skip.
    let (totals, of) = &counts[0];
    assert_eq!(of.checks.rules(), 176);
    assert_eq!((of.checks.never_matches, of.checks.always_matches, of.checks.skipped), (44, 44, 88));
    assert!(of.defaults.always_matches >= 20, "{:?}", of.defaults);
    // 234 rules are skipped, counting each rule of a chain as the files
    // do: 211 steps of the plan.
    assert!(of.skipped_with_chained >= 234, "{of:?}");
    assert!(totals.skipped >= 211, "{totals:?}");
    // Level 4: no check matches, and nothing is skipped because of them.
    let (_, of) = &counts[1];
    assert_eq!(of.checks.never_matches, 176);
    assert!(of.defaults.always_matches >= 18 && of.defaults.never_matches >= 2, "{:?}", of.defaults);
}
