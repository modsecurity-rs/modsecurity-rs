//! The folded steps of a plan against all its steps: a transaction must not
//! be able to tell them apart. On generated rule sets, on OWASP CRS, and
//! the rules that say when the folded steps are followed.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::*;
use crate::audit_log::{Parts, format};
use crate::instance::{ModSecurity, ServerLogEntry, ServerLogFormat};
use crate::rules_set::Rules;
use crate::rules_set::analysis::tests::{Random, generate, seeds};
use crate::test_support::rules_with_log;
use crate::transaction::Transaction;
use modsecurity_collections::KeyExclusions;

fn rules(conf: &str, folding: Folding) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.set_folding(folding);
    rules.load(conf).unwrap_or_else(|e| panic!("{}: {conf}", e.message()));
    rules.build()
}

/// The folded steps of the request headers phase of `conf`, in short:
/// `marker`, `rule N`, `removed N`, and `assign N` with its writes, its
/// marker (`>M`), its count (`+N`) and `pass`. `None` when the phase is not
/// folded.
fn folded(conf: &str) -> Option<Vec<String>> {
    let rules = rules(conf, Folding::Unlogged);
    let steps = rules.plan().folded(Phase::RequestHeaders)?;
    let id = |rule: &Rule| rule.id().unwrap_or(0);
    let show = |step: &Step| match step {
        Step::Marker { name } => format!("marker {name}"),
        Step::Rule { rule, .. } => format!("rule {}", id(rule)),
        Step::Removed { rule, .. } => format!("removed {}", id(rule)),
        Step::Assign { rule, writes, skip_after, skip, pass } => {
            let mut text = format!("assign {}", id(rule));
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
            if *pass {
                text += " pass";
            }
            text
        }
    };
    Some(steps.iter().map(show).collect())
}

#[test]
fn the_folded_steps_of_a_phase() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.level=1,setvar:tx.n=+2,setvar:!tx.gone"
        SecRule TX:level "@lt 1" "id:2,phase:1,pass,nolog,skipAfter:END"
        SecRule ARGS "@rx a" "id:3,phase:1,deny"
        SecRule TX:level "@lt 2" "id:4,phase:1,nolog,skipAfter:END"
        SecRule ARGS "@rx b" "id:5,phase:1,deny"
        SecRule ARGS "@rx c" "id:6,phase:1,deny"
        SecMarker END
        SecRule ARGS "@rx d" "id:7,phase:1,deny"
        SecRuleRemoveById 6
    "#;
    assert_eq!(
        folded(conf).unwrap(),
        // Rule 2 never matches; rule 5 is never evaluated. Rule 6 was not
        // going to run: it stays as it is in all the steps.
        ["assign 1 level=1 n=2 !gone pass", "rule 3", "assign 4 >END", "removed 6", "marker END", "rule 7"]
    );
    // Nothing to fold: the phase has no folded steps.
    assert_eq!(folded("SecRule ARGS \"@rx a\" \"id:1,phase:1,deny\"\nSecMarker END"), None);

    // A rule whose scores are removed is not folded: what it does is not
    // only its writes (the audit log names it in `score_removals`). Its
    // score is unknown to the rules after it.
    let scores = r#"
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.anomaly_score=5,setvar:tx.other=1"
        SecRule TX:anomaly_score "@ge 5" "id:2,phase:1,pass,nolog,setvar:tx.blocked=1"
        SecAction "id:3,phase:1,pass,nolog,setvar:tx.n=1"
    "#;
    assert_eq!(
        folded(scores).unwrap(),
        ["assign 1 anomaly_score=5 other=1 pass", "assign 2 blocked=1 pass", "assign 3 n=1 pass"]
    );
    assert_eq!(folded(&format!("{scores}\nSecRemoveScoreById 1")).unwrap(), ["rule 1", "rule 2", "assign 3 n=1 pass"]);
    assert_eq!(
        folded(&format!("{scores}\nSecRemoveScoreById 2")).unwrap(),
        ["assign 1 anomaly_score=5 other=1 pass", "assign 2 blocked=1 pass", "assign 3 n=1 pass"]
    );
    // A `ctl:removeScoreById` before it may have run.
    let ctl = format!("SecRule ARGS \"@rx a\" \"id:9,phase:1,pass,nolog,ctl:removeScoreById=1\"\n{scores}");
    assert_eq!(folded(&ctl).unwrap(), ["rule 9", "rule 1", "rule 2", "assign 3 n=1 pass"]);
    assert_eq!(folded("SecMarker END"), None);
}

#[test]
fn skip_counts_the_folded_steps() {
    // The `skip` of a rule that always matches counts the steps that stay.
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,skip:4"
        SecRule &TX:a "@eq 1" "id:2,phase:1,pass,nolog"
        SecMarker M
        SecRule ARGS "@rx a" "id:3,phase:1,deny"
        SecRule ARGS "@rx b" "id:4,phase:1,deny"
        SecRule ARGS "@rx c" "id:5,phase:1,deny"
        SecRule ARGS "@rx d" "id:6,phase:1,deny"
        SecRuleRemoveById 4
    "#;
    // Rules 2, 3 and 5 are never evaluated; rule 4, removed by a directive,
    // is counted and stays.
    assert_eq!(folded(conf).unwrap(), ["assign 1 +1 pass", "marker M", "removed 4", "rule 6"]);
    let conf = r#"
        SecRule ARGS "@rx a" "id:1,phase:1,pass,nolog,ctl:ruleRemoveById=2"
        SecAction "id:2,phase:1,pass,nolog,skip:2"
        SecRule &TX:a "@eq 1" "id:3,phase:1,pass,nolog"
        SecRule ARGS "@rx b" "id:4,phase:1,deny"
        SecRule ARGS "@rx c" "id:5,phase:1,deny"
    "#;
    // Rule 3 never matches, skipped or not: of the two rules that rule 2
    // skips, one stays.
    assert_eq!(folded(conf).unwrap(), ["rule 1", "assign 2 +1 pass", "rule 4", "rule 5"]);
    // With a `skipAfter` too, the count starts after the marker; without
    // the marker in the rest of the phase it does not start.
    let conf = r#"
        SecMarker BEFORE
        SecAction "id:1,phase:1,pass,nolog,skip:2,skipAfter:M"
        SecRule ARGS "@rx a" "id:2,phase:1,deny"
        SecMarker M
        SecRule &TX:a "@eq 1" "id:3,phase:1,pass,nolog"
        SecRule ARGS "@rx b" "id:4,phase:1,deny"
        SecAction "id:5,phase:1,pass,nolog,skip:1,skipAfter:BEFORE"
        SecRule ARGS "@rx c" "id:6,phase:1,deny"
    "#;
    assert_eq!(folded(conf).unwrap(), ["marker BEFORE", "assign 1 >M pass", "marker M", "assign 5 >BEFORE pass"]);

    // The `skip` of a rule that is evaluated counts all the steps: its
    // phase is not folded. Another phase is.
    let conf = r#"
        SecRule ARGS "@rx a" "id:1,phase:1,pass,nolog,skip:1"
        SecRule &TX:a "@eq 1" "id:2,phase:1,pass,nolog"
        SecRule &TX:a "@eq 1" "id:3,phase:2,pass,nolog"
    "#;
    assert_eq!(folded(conf), None);
    let rules = rules(conf, Folding::Unlogged);
    assert_eq!(rules.plan().folded(Phase::RequestBody).map(<[Step]>::len), Some(0));
    // A `skip:0` skips nothing.
    assert!(folded(&conf.replace("skip:1", "skip:0")).is_some());
}

/// A rule set whose debug log shows the rules being evaluated (level 4 and
/// above) is not folded.
#[test]
fn a_rule_set_that_logs_its_rules_is_not_folded() {
    let conf = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=1\"\nSecRule TX:a \"@eq 2\" \"id:2,phase:1,deny\"";
    let is_folded = |rules: &Rules| rules.plan().folded(Phase::RequestHeaders).is_some();
    // The level counts with a file to write to.
    let with_log = |level: &str| format!("SecDebugLog /dev/null\n{level}");
    let with = |debug_log: &str| {
        let mut rules = RulesBuilder::new();
        rules.load(&format!("{debug_log}\n{conf}")).unwrap();
        rules
    };
    assert!(is_folded(&with("").build()));
    for level in 0..=3 {
        assert!(is_folded(&with(&with_log(&format!("SecDebugLogLevel {level}"))).build()), "level {level}");
    }
    for level in 4..=9 {
        assert!(!is_folded(&with(&with_log(&format!("SecDebugLogLevel {level}"))).build()), "level {level}");
    }

    assert!(is_folded(&with("SecDebugLogLevel 9").build()), "a level without a file");

    // A later load or merge counts.
    let mut rules = with("");
    rules.load(&with_log("SecDebugLogLevel 9")).unwrap();
    assert!(!is_folded(&rules.build()));
    let mut rules = with("");
    let mut level = RulesBuilder::new();
    level.load(&with_log("SecDebugLogLevel 4")).unwrap();
    rules.merge(&level.build()).unwrap();
    assert!(!is_folded(&rules.build()));

    // The switches of the tests.
    let (mut logged, log) = rules_with_log();
    logged.load(conf).unwrap();
    let logged = logged.build();
    assert!(!is_folded(&logged));
    let mut logged = logged.into_builder();
    logged.set_folding(Folding::Always);
    let logged = logged.build();
    assert!(is_folded(&logged));
    let mut rules = with("");
    rules.set_folding(Folding::Never);
    assert!(!is_folded(&rules.build()));

    // A folded rule leaves no line: that is why.
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, &logged, None);
    t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    assert_eq!(t.collections.tx.get(b"a"), Some(&b"1"[..]));
    assert!(!log.messages().iter().any(|line| line.starts_with("(Rule: ")), "{}", log.text());
}

/// The steps a transaction of `rules` follows in each of `phases`,
/// evaluated in this order: `true` for the folded ones.
fn follows_folded(rules: &Rules, phases: &[Phase]) -> Vec<bool> {
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    phases.iter().map(|&phase| t.eval.evaluates_in_order(phase, rules.plan())).collect()
}

/// The folded steps are for a transaction that evaluates the phases in
/// order, each once.
#[test]
fn the_folded_steps_are_for_phases_in_order() {
    use Phase::{Connection, Logging, RequestBody, RequestHeaders, ResponseBody, ResponseHeaders};
    let conf = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=1\"";
    let rules = rules(conf, Folding::Unlogged);
    let all = [Connection, RequestHeaders, RequestBody, ResponseHeaders, ResponseBody, Logging];
    assert_eq!(follows_folded(&rules, &all), [true; 6]);
    // A phase left out: the ones after it follow all the steps.
    assert_eq!(
        follows_folded(&rules, &[Connection, RequestHeaders, ResponseHeaders, Logging]),
        [true, true, false, false]
    );
    assert_eq!(follows_folded(&rules, &[Connection, RequestBody, ResponseHeaders]), [true, false, false]);
    // A phase twice: from the second time on.
    assert_eq!(
        follows_folded(&rules, &[Connection, RequestHeaders, RequestHeaders, RequestBody]),
        [true, true, false, false]
    );
    assert_eq!(follows_folded(&rules, &[Connection, Connection, RequestHeaders]), [true, false, false]);
    // A phase before an earlier one.
    assert_eq!(follows_folded(&rules, &[Connection, RequestBody, RequestHeaders]), [true, false, false]);
    assert_eq!(follows_folded(&rules, &[Logging, Logging]), [false, false]);
    // The connection phase may be left out when it has no rule,
    assert_eq!(follows_folded(&rules, &all[1..]), [true; 5]);
    assert_eq!(follows_folded(&rules, &[RequestBody]), [false]);
    // but not come later,
    assert_eq!(follows_folded(&rules, &[RequestHeaders, Connection, RequestBody]), [true, false, false]);
    // and not when it has a rule.
    let with_connection_rule = format!("{conf}\nSecAction \"id:2,phase:0,pass,nolog,setvar:tx.b=1\"");
    let rules = self::rules(&with_connection_rule, Folding::Unlogged);
    assert_eq!(follows_folded(&rules, &all), [true; 6]);
    assert_eq!(follows_folded(&rules, &all[1..]), [false; 5]);
}

/// What the order is for: a rule that is folded on what an earlier phase
/// wrote is evaluated when that phase did not run, or ran twice.
#[test]
fn a_phase_left_out_or_repeated() {
    let conf = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.n=+1"
        SecRule TX:n "@eq 1" "id:2,phase:2,pass,nolog,skipAfter:END"
        SecAction "id:3,phase:2,deny,status:403,nolog"
        SecMarker END
    "#;
    assert_eq!(folded(conf).unwrap(), ["assign 1 n=1 pass", "marker END"]);
    let status = |headers_phases: usize| {
        let rules = rules(conf, Folding::Unlogged);
        assert_eq!(rules.plan().folded(Phase::RequestBody).map(<[Step]>::len), Some(2));
        let ms = ModSecurity::new();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        for _ in 0..headers_phases {
            t.process_request_headers();
        }
        t.process_request_body();
        t.intervention().map(|it| it.status)
    };
    assert_eq!(status(1), None);
    // TX:n is not 1: rule 2 does not match, and rule 3 denies.
    assert_eq!(status(0), Some(403));
    assert_eq!(status(2), Some(403));
}

/// With an intervention pending, a phase ends after the first rule it
/// evaluates, also when that rule is one the folded steps leave out.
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
    for folding in [Folding::Never, Folding::Unlogged] {
        let rules = rules(conf, folding);
        let ms = ModSecurity::new();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        // The server does not take the intervention. Rule 2 is evaluated
        // and ends the phase: rule 3 does not change the status.
        t.process_request_body();
        assert_eq!(t.outcome.intervention.status(), Some(403), "{folding:?}");
        // The `pass` of rule 4 drops the intervention, and the phase goes
        // on: rule 5 sets a status.
        t.process_response_headers(200, "HTTP/1.1");
        assert_eq!(t.intervention(), None, "{folding:?}");
        assert_eq!(t.outcome.intervention.status(), Some(404), "{folding:?}");
        assert_eq!(t.collections.tx.get(b"a"), Some(&b"1"[..]));
    }
}

/// A folded rule honours what the transaction does to its rule: a `ctl`
/// action that removes it, `allow`, a skip. Its `pass` drops a pending
/// status only when the rule engine is `On`.
#[test]
fn an_assignment_runs_when_its_rule_would() {
    let tx = |conf: &str, uri: &str| {
        let seen = [Folding::Never, Folding::Unlogged].map(|folding| {
            let rules = rules(conf, folding);
            assert_eq!(rules.plan().folded(Phase::RequestHeaders).is_some(), folding == Folding::Unlogged);
            let ms = ModSecurity::new();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
            t.process_uri(uri.as_bytes(), b"GET", b"1.1");
            t.process_request_headers();
            let a = t.collections.tx.get(b"a").map(|value| String::from_utf8_lossy(value).into_owned());
            (a, t.outcome.intervention.status())
        });
        assert_eq!(seen[0], seen[1], "{conf}");
        seen[1].clone()
    };
    let assign = "SecAction \"id:2,phase:1,pass,nolog,tag:'t',setvar:tx.a=1\"";
    for (before, removed) in [
        ("pass,ctl:ruleRemoveById=2", true),
        ("pass,ctl:ruleRemoveByTag=t", true),
        ("pass,ctl:ruleRemoveById=3", false),
        ("allow", true),
        ("allow:phase", true),
        ("pass,skipAfter:END", true),
        ("pass,setvar:tx.b=1", false),
    ] {
        let conf = format!(
            "SecRuleEngine On\nSecRule ARGS:x \"@streq 1\" \"id:1,phase:1,nolog,{before}\"\n{assign}\nSecMarker END"
        );
        assert_eq!(tx(&conf, "/?x=1").0.is_none(), removed, "{before}");
        assert_eq!(tx(&conf, "/?x=0").0.as_deref(), Some("1"), "{before}");
    }

    let conf = |engine: &str, pass: &str| {
        format!(
            "SecRuleEngine {engine}\n\
             SecRule ARGS:x \"@streq 1\" \"id:1,phase:1,nolog,status:404\"\n\
             SecAction \"id:2,phase:1,{pass}nolog,setvar:tx.a=1\""
        )
    };
    assert_eq!(tx(&conf("On", "pass,"), "/?x=1"), (Some("1".to_string()), None));
    assert_eq!(tx(&conf("On", ""), "/?x=1"), (Some("1".to_string()), Some(404)));
    assert_eq!(tx(&conf("DetectionOnly", "pass,"), "/?x=1"), (Some("1".to_string()), Some(404)));
}

// ---------------------------------------------------------------------
// Generated rule sets
// ---------------------------------------------------------------------

/// A call of a transaction that evaluates a phase (`process_uri` comes
/// with the first that is not the connection's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Call {
    Connection,
    RequestHeaders,
    RequestBody,
    ResponseHeaders,
    ResponseBody,
    Logging,
}

impl Call {
    pub(super) const ALL: [Call; 6] = [
        Call::Connection,
        Call::RequestHeaders,
        Call::RequestBody,
        Call::ResponseHeaders,
        Call::ResponseBody,
        Call::Logging,
    ];
}

/// A request and how a server runs it.
#[derive(Debug, Clone)]
pub(super) struct Scenario {
    pub(super) uri: &'static str,
    pub(super) headers: Vec<(&'static str, String)>,
    pub(super) body: Vec<u8>,
    pub(super) calls: Vec<Call>,
    /// The server takes the intervention after each call; otherwise it
    /// stays pending for the next phases.
    pub(super) takes_interventions: bool,
    /// The `TX` values the connector sets before the request headers phase
    /// (`set_tx_var`).
    pub(super) tx_vars: Vec<(&'static str, &'static str)>,
}

/// Everything a transaction lets a server, a rule or a log see.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Seen {
    /// After each call: the intervention (taken or pending), the skip in
    /// progress, the records the rules named (`initcol`, `setsid`, `setuid`,
    /// `setrsc`), and `TX` in the order of the collection.
    pub(super) after_calls: Vec<String>,
    /// The rule messages: the id of the rule and the log line.
    pub(super) messages: Vec<(Option<crate::rule::Id>, String)>,
    server_log: Vec<String>,
    /// The audit log entry with every part, in both formats.
    audit: (String, String),
}

fn tx_of(t: &Transaction<'_>) -> Vec<(String, String)> {
    let mut values = Vec::new();
    t.collections.tx.resolve_all(&mut values, &KeyExclusions::default());
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    values.iter().map(|v| (text(v.key()), text(v.value()))).collect()
}

pub(super) fn see(rules: &Rules, scenario: &Scenario) -> Seen {
    let server_log = Arc::new(Mutex::new(Vec::new()));
    let mut ms = ModSecurity::new();
    let lines = server_log.clone();
    ms.set_server_log_cb(
        ServerLogFormat::Text,
        Box::new(move |_, entry| {
            let line = match entry {
                ServerLogEntry::Text(text) => text.to_string(),
                ServerLogEntry::RuleMessage(message, t) => message.error_log(t),
            };
            lines.lock().unwrap().push(line);
        }),
    );
    // The same id and time: they are in the logs.
    let mut t = Transaction::with_id(&ms, rules, "folding", None);
    t.time_stamp = 1_700_000_000;
    let mut after_calls = Vec::new();
    let mut has_uri = false;
    for call in &scenario.calls {
        if *call != Call::Connection && !has_uri {
            t.process_uri(scenario.uri.as_bytes(), b"POST", b"1.1");
            has_uri = true;
        }
        match call {
            Call::Connection => t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80),
            Call::RequestHeaders => {
                for (name, value) in &scenario.headers {
                    t.add_request_header(name.as_bytes(), value.as_bytes());
                }
                for (key, value) in &scenario.tx_vars {
                    t.set_tx_var(key.as_bytes(), value.as_bytes());
                }
                t.process_request_headers()
            }
            Call::RequestBody => {
                t.append_request_body(&scenario.body);
                t.process_request_body()
            }
            Call::ResponseHeaders => t.process_response_headers(200, "HTTP/1.1"),
            Call::ResponseBody => t.process_response_body(),
            Call::Logging => t.process_logging(),
        }
        let pending = format!("{:?}", t.outcome.intervention);
        let taken = if scenario.takes_interventions { t.intervention() } else { None };
        let named = [&t.collections.ip, &t.collections.session, &t.collections.user, &t.collections.resource]
            .map(|collection| String::from_utf8_lossy(collection.key()).into_owned());
        after_calls.push(format!(
            "{call:?}: {pending} {taken:?} marker {:?} skip {} allow {:?} records {named:?} TX {:?}",
            t.eval.marker,
            t.eval.skip_next,
            t.eval.allow_type,
            tx_of(&t)
        ));
    }
    let messages = t.rule_messages().iter().map(|m| (m.rule_id(), m.error_log(&t))).collect();
    let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
    let audit = (text(format::json(&t, Parts::all())), text(format::native(&t, Parts::all(), "-z--", "")));
    drop(t);
    let server_log = server_log.lock().unwrap().clone();
    Seen { after_calls, messages, server_log, audit }
}

/// Runs `scenario` with all the steps and with the folded ones, and checks
/// that nothing tells them apart.
fn assert_same(full: &Rules, folded: &Rules, scenario: &Scenario, context: &dyn Fn() -> String) -> Seen {
    let (expected, seen) = (see(full, scenario), see(folded, scenario));
    if expected != seen {
        let differ = expected.after_calls.iter().zip(&seen.after_calls).find(|(a, b)| a != b);
        panic!(
            "the folded steps differ: {scenario:?}\n{}\nfirst call that differs:\n all:    {:?}\n folded: {:?}\n\
             all: {expected:#?}\nfolded: {seen:#?}",
            context(),
            differ.map(|d| d.0),
            differ.map(|d| d.1)
        );
    }
    seen
}

/// The ways a server calls a transaction of a generated rule set: every
/// phase, phases left out (the connection's, one in the middle, the last
/// ones), a phase twice, and one order drawn for the seed.
pub(super) fn call_orders(random: &mut Random) -> Vec<Vec<Call>> {
    use Call::*;
    let mut drawn: Vec<Call> = Call::ALL.into_iter().filter(|_| random.chance(75)).collect();
    if random.chance(40) && !drawn.is_empty() {
        let again = drawn[random.below(drawn.len())];
        drawn.insert(random.below(drawn.len() + 1), again);
    }
    vec![
        Call::ALL.to_vec(),
        Call::ALL[1..].to_vec(),
        vec![Connection, RequestHeaders, ResponseHeaders, ResponseBody, Logging],
        vec![Connection, RequestHeaders, RequestBody, Logging],
        vec![Connection, RequestBody, ResponseHeaders, ResponseBody, Logging],
        vec![Connection, RequestHeaders, RequestHeaders, RequestBody, ResponseHeaders, ResponseBody, Logging],
        vec![Connection, RequestHeaders, RequestBody, RequestBody, ResponseHeaders, ResponseBody, Logging, Logging],
        drawn,
    ]
}

/// On generated rule sets, a transaction that follows the folded steps
/// does what one that follows all the steps does: the interventions after
/// each call, the rule messages, the server log, the audit log entry, and
/// `TX` and the skip in progress after each phase. With the rule engine
/// `On` and `DetectionOnly`, with a request body over a limit that rejects
/// (an intervention no rule made), with servers that take the intervention
/// or leave it pending, that leave phases out or call one twice.
///
/// Each seed is three rule sets (see [`seeds`] to run more than the suite
/// does).
#[test]
fn folded_and_full_plans_agree_on_generated_rule_sets() {
    let body_limit = "SecRequestBodyAccess On\nSecRequestBodyLimit 4\nSecRequestBodyLimitAction Reject\n";
    let (mut rule_sets, mut folded_sets, mut runs, mut steps, mut folded_steps) = (0, 0, 0u64, 0, 0);
    let (mut intercepted, mut with_messages) = (0u64, 0u64);
    for seed in seeds(2500) {
        let generated = generate(seed);
        let mut random = Random::new(seed ^ 0x9e37_79b9_7f4a_7c15);
        let orders = call_orders(&mut random);
        let confs = [
            generated.conf.clone(),
            generated.conf.replace("SecRuleEngine On", "SecRuleEngine DetectionOnly"),
            format!("{body_limit}{}", generated.conf),
        ];
        for (kind, conf) in confs.iter().enumerate() {
            let (full, folded) = (rules(conf, Folding::Never), rules(conf, Folding::Unlogged));
            let (all, left) = folded.plan().step_counts();
            assert_eq!(full.plan().step_counts(), (all, all));
            rule_sets += 1;
            folded_sets += usize::from(left < all);
            steps += all;
            folded_steps += left;
            let every_phase = orders[0].clone();
            // Every order with the rule set as generated; the others with
            // every phase and with the order drawn.
            let orders: Vec<&Vec<Call>> = match kind {
                0 => orders.iter().collect(),
                _ => vec![&orders[0], &orders[7]],
            };
            for calls in orders {
                for (uri, takes_interventions) in [("/?x=1", false), ("/?x=1", true), ("/?x=0", false)] {
                    let scenario = Scenario {
                        uri,
                        headers: Vec::new(),
                        body: b"0123456789".to_vec(),
                        calls: calls.clone(),
                        takes_interventions,
                        tx_vars: Vec::new(),
                    };
                    let seen = assert_same(&full, &folded, &scenario, &|| format!("seed {seed}\n{conf}"));
                    runs += 1;
                    intercepted += u64::from(seen.after_calls.iter().any(|call| call.contains("Disruptive")));
                    with_messages += u64::from(!seen.messages.is_empty());
                }
            }
            // A key set by the connector before the rules, one they write
            // or not.
            let scenario = Scenario {
                uri: "/?x=1",
                headers: Vec::new(),
                body: b"0123456789".to_vec(),
                calls: every_phase,
                takes_interventions: false,
                tx_vars: vec![(random.pick(&TX_VAR_KEYS), random.pick(&["0", "1", "5", "x"]))],
            };
            assert_same(&full, &folded, &scenario, &|| format!("seed {seed}, {:?}\n{conf}", scenario.tx_vars));
            let mut declared = rules(conf, Folding::Unlogged).into_builder();
            declared.declare_tx_vars([scenario.tx_vars[0].0]);
            let declared = declared.build();
            assert_same(&full, &declared, &scenario, &|| {
                format!("seed {seed}, declared {:?}\n{conf}", scenario.tx_vars)
            });
            runs += 2;
        }
    }
    println!(
        "{rule_sets} rule sets ({folded_sets} with folded steps: {folded_steps} of {steps} steps are left), \
         {runs} requests compared ({intercepted} with an intervention, {with_messages} with rule messages)"
    );
    // The rule sets are worth the test.
    assert!(folded_sets * 10 > rule_sets * 8, "{folded_sets} of {rule_sets}");
    assert!(folded_steps * 100 < steps * 85, "{folded_steps} of {steps}");
    assert!(intercepted * 10 > runs && with_messages * 50 > runs, "{intercepted} {with_messages} of {runs}");
}

/// The keys a generated scenario's connector sets: those of the generated
/// rules, in another case too.
const TX_VAR_KEYS: [&str; 5] = ["a", "b", "C", "d", "e"];

// ---------------------------------------------------------------------
// OWASP CRS
// ---------------------------------------------------------------------

/// `CRS_DIR`: an OWASP CRS checkout.
pub(super) fn crs_dir() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("CRS_DIR")?);
    dir.join("rules").is_dir().then_some(dir)
}

/// CRS with its stock setup, blocking, and `after_setup` between the setup
/// and the rules.
pub(super) fn crs(dir: &Path, after_setup: &str, folding: Folding) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.set_folding(folding);
    // The rule is the one of `modsecurity.conf-recommended`.
    let engine = r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecResponseBodyAccess On
        SecRule REQUEST_HEADERS:Content-Type "^application/json" \
            "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
    "#;
    rules.load(engine).unwrap();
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

/// Requests for CRS: benign ones and attacks.
pub(super) fn crs_scenarios() -> Vec<(&'static str, Scenario)> {
    let request = |uri, user_agent: &str, content_type: &str, body: &[u8]| {
        let mut headers = vec![
            ("Host", "example.com".to_string()),
            ("User-Agent", user_agent.to_string()),
            ("Accept", "text/html,application/json;q=0.9,*/*;q=0.8".to_string()),
        ];
        if !body.is_empty() {
            headers.push(("Content-Type", content_type.to_string()));
            headers.push(("Content-Length", body.len().to_string()));
        }
        Scenario {
            uri,
            headers,
            body: body.to_vec(),
            calls: Call::ALL.to_vec(),
            takes_interventions: true,
            tx_vars: Vec::new(),
        }
    };
    let browser = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
    let form = "application/x-www-form-urlencoded";
    let mut scenarios = vec![
        ("a benign GET", request("/index.html?page=2&sort=name", browser, "", b"")),
        (
            "an SQL injection in a query argument",
            request("/items?id=1%27%20OR%20%271%27=%271%27--%20", browser, "", b""),
        ),
        ("an XSS in a POST body", request("/comment", browser, form, b"text=%3Cscript%3Ealert(1)%3C%2Fscript%3E&ok=1")),
        (
            "a benign JSON body",
            request(
                "/api/items",
                browser,
                "application/json",
                br#"{"name": "chair", "tags": ["a", "b"], "price": 12.5}"#,
            ),
        ),
        (
            "an attack in a JSON body",
            request("/api/items", browser, "application/json", br#"{"name": "x' UNION SELECT password FROM users--"}"#),
        ),
        ("a scanner user agent", request("/", "Mozilla/5.0 (compatible; Nikto/2.1.6)", "", b"")),
        ("a path traversal", request("/download?file=../../../../etc/passwd", browser, "", b"")),
        ("a benign form", request("/login", browser, form, b"user=alice&password=correct+horse")),
    ];
    // Servers that leave the intervention pending, a phase out, or that
    // answer after the request headers.
    let attack = scenarios[1].1.clone();
    scenarios
        .push(("an attack whose intervention is not taken", Scenario { takes_interventions: false, ..attack.clone() }));
    let calls = vec![Call::Connection, Call::RequestHeaders, Call::ResponseHeaders, Call::ResponseBody, Call::Logging];
    scenarios.push(("an attack without the request body phase", Scenario { calls, ..attack.clone() }));
    scenarios.push((
        "an attack without the connection phase",
        Scenario { calls: Call::ALL[1..].to_vec(), ..attack.clone() },
    ));
    let calls = vec![Call::Connection, Call::RequestHeaders, Call::Logging];
    scenarios.push(("a benign request answered after its headers", Scenario { calls, ..scenarios[0].1.clone() }));
    scenarios
}

/// OWASP CRS at paranoia levels 1 and 4 (when `CRS_DIR` is set): requests
/// through all the steps and through the folded ones give the same, and
/// the folded steps at level 1 are about half of all (`--nocapture` prints
/// the counts).
#[test]
fn folded_and_full_plans_agree_on_owasp_crs() {
    let Some(dir) = crs_dir() else {
        eprintln!("CRS_DIR is not set: not comparing the plans of OWASP CRS");
        return;
    };
    let level_4 = "SecAction \"id:900000,phase:1,pass,t:none,nolog,\
                   setvar:tx.blocking_paranoia_level=4,setvar:tx.detection_paranoia_level=4\"";
    for (level, after_setup) in [(1, ""), (4, level_4)] {
        let (full, folded) = (crs(&dir, after_setup, Folding::Never), crs(&dir, after_setup, Folding::Unlogged));
        let plan = folded.plan();
        let (all, left) = plan.step_counts();
        assert_eq!(full.plan().step_counts(), (all, all));
        let count = |steps: &[Step], wanted: fn(&Step) -> bool| steps.iter().filter(|step| wanted(step)).count();
        println!("OWASP CRS at paranoia level {level}: {left} folded steps of {all}");
        for phase in Phase::EVALUATED {
            let (steps, folded) = (plan.for_phase(phase), plan.folded(phase));
            let Some(folded) = folded else {
                println!("  {phase:?}: {} steps, not folded", steps.len());
                continue;
            };
            println!(
                "  {phase:?}: {} steps ({} rules, {} markers), folded {} ({} rules, {} assignments, {} markers)",
                steps.len(),
                count(steps, |step| matches!(step, Step::Rule { .. })),
                count(steps, |step| matches!(step, Step::Marker { .. })),
                folded.len(),
                count(folded, |step| matches!(step, Step::Rule { .. })),
                count(folded, |step| matches!(step, Step::Assign { .. })),
                count(folded, |step| matches!(step, Step::Marker { .. })),
            );
        }
        let rules_of = |folded: bool| -> usize {
            let steps = Phase::EVALUATED.iter().flat_map(|&phase| match (folded, plan.folded(phase)) {
                (true, Some(steps)) => steps,
                _ => plan.for_phase(phase),
            });
            steps.filter(|step| !matches!(step, Step::Marker { .. })).count()
        };
        println!("  without the markers: {} of {}", rules_of(true), rules_of(false));
        if level == 1 {
            assert!(rules_of(false) >= 593, "{}", rules_of(false));
            assert!(rules_of(true) <= 320, "{}", rules_of(true));
        }

        for (name, scenario) in crs_scenarios() {
            let seen = assert_same(&full, &folded, &scenario, &|| format!("OWASP CRS at level {level}: {name}"));
            let blocked = seen.after_calls.iter().any(|call| call.contains("Disruptive"));
            println!("  {name}: {} rule messages{}", seen.messages.len(), if blocked { ", blocked" } else { "" });
            // The requests are what their names say (at level 4 a benign
            // request may be blocked too).
            if name.contains("benign") {
                assert!(!blocked || level == 4, "{name}");
            } else if !name.contains("without the request body") {
                assert!(blocked, "{name}");
            }
        }
    }
}

/// A transaction with `TX:key` set by the connector (`set_tx_var`, nginx's
/// `modsecurity_tx_var`) before the rules of the request headers phase:
/// what it leaves in `TX:out`, and whether it followed all the steps.
fn out_with_tx_var(rules: &Rules, key: &[u8], value: &[u8]) -> (Option<Vec<u8>>, bool) {
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    t.process_connection("10.0.0.1", 1234, "10.0.0.2", 80);
    t.process_uri(b"/", b"GET", b"1.1");
    if !key.is_empty() {
        t.set_tx_var(key, value);
    }
    t.process_request_headers();
    (t.collections.tx.get(b"out").map(<[u8]>::to_vec), t.eval.tx_set_before_rules)
}

/// `conf` with `declared` declared as set by the connector.
fn declared(conf: &str, folding: Folding, declared: &[&str]) -> Rules {
    let mut rules = rules(conf, folding).into_builder();
    rules.declare_tx_vars(declared);
    rules.build()
}

/// A key no rule writes may have a value all the same: the connector's.
/// Declared, the rules that read it are kept (the rest of the phase is
/// still folded); not declared, they are folded away as never matching
/// (the key taken as absent), and a transaction whose connector sets it
/// follows all the steps.
#[test]
fn a_tx_key_only_the_connector_sets() {
    let conf = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.level=1\"\n\
                SecRule TX:level \"@eq 2\" \"id:2,phase:1,pass,nolog,setvar:tx.high=1\"\n\
                SecRule TX:ssl_ja4 \"@rx ^t13\" \"id:3,phase:1,pass,nolog,setvar:tx.out=tls13\"\n\
                SecRule TX:ssl_ja4 \"!@rx ^t13\" \"id:4,phase:1,pass,nolog,setvar:tx.out=other\"\n\
                SecRule &TX:ssl_ja4 \"@eq 0\" \"id:5,phase:1,pass,nolog,setvar:tx.out=none\"";
    let steps = |rules: &Rules| -> Vec<String> {
        let steps = rules.plan().folded(Phase::RequestHeaders).unwrap();
        steps
            .iter()
            .map(|step| match step {
                Step::Rule { rule, .. } => format!("rule {}", rule.id().unwrap_or(0)),
                Step::Assign { rule, .. } => format!("assign {}", rule.id().unwrap_or(0)),
                _ => "other".to_string(),
            })
            .collect()
    };
    assert_eq!(steps(&declared(conf, Folding::Unlogged, &["SSL_JA4"])), ["assign 1", "rule 3", "rule 4", "rule 5"]);
    assert_eq!(steps(&rules(conf, Folding::Unlogged)), ["assign 1", "assign 5"]);
    for (folding, keys) in [(Folding::Always, &["ssl_ja4"][..]), (Folding::Always, &[]), (Folding::Never, &[])] {
        let rules = declared(conf, folding, keys);
        let unfolds = folding == Folding::Always && keys.is_empty();
        let why = format!("{folding:?} {keys:?}");
        assert_eq!(out_with_tx_var(&rules, b"ssl_ja4", b"t13d1516h2"), (Some(b"tls13".to_vec()), unfolds), "{why}");
        assert_eq!(out_with_tx_var(&rules, b"SSL_JA4", b"t12d1516h2"), (Some(b"other".to_vec()), unfolds), "{why}");
        assert_eq!(out_with_tx_var(&rules, b"", b""), (Some(b"none".to_vec()), false), "{why}");
        // A key no rule names changes nothing.
        assert_eq!(out_with_tx_var(&rules, b"unrelated", b"1"), (Some(b"none".to_vec()), false), "{why}");
    }
}

/// A key the rules write, set by the connector before them: declared, the
/// rules that read it are kept; not declared, the transaction follows all
/// the steps. Either way the connector's paranoia level is not replaced by
/// the default, and the rule of level 2 runs.
#[test]
fn a_tx_key_the_rules_write_set_by_the_connector() {
    let conf = "SecRule &TX:level \"@eq 0\" \"id:1,phase:1,pass,nolog,setvar:tx.level=1\"\n\
                SecRule TX:level \"@ge 2\" \"id:2,phase:1,pass,nolog,setvar:tx.out=level2\"";
    assert_eq!(folded(conf).unwrap(), ["assign 1 level=1 pass"]);
    assert!(declared(conf, Folding::Unlogged, &["level"]).plan().folded(Phase::RequestHeaders).is_none());
    for (folding, keys) in [(Folding::Always, &["Level"][..]), (Folding::Always, &[]), (Folding::Never, &[])] {
        let rules = declared(conf, folding, keys);
        let unfolds = folding == Folding::Always && keys.is_empty();
        let why = format!("{folding:?} {keys:?}");
        assert_eq!(out_with_tx_var(&rules, b"Level", b"2"), (Some(b"level2".to_vec()), unfolds), "{why}");
        assert_eq!(out_with_tx_var(&rules, b"", b""), (None, false), "{why}");
        assert_eq!(out_with_tx_var(&rules, b"other", b"2"), (None, false), "{why}");
    }
}

/// A declaration is kept by a merge, and a new one makes a new plan.
#[test]
fn declared_tx_keys_and_the_plan() {
    let conf = "SecRule TX:ssl_ja4 \"@rx ^t13\" \"id:3,phase:1,pass,nolog,setvar:tx.out=tls13\"";
    let rules = rules(conf, Folding::Unlogged);
    assert!(rules.plan().is_folded());
    let mut rules = rules.into_builder();
    rules.declare_tx_vars(["ssl_ja4"]);
    let rules = rules.build();
    assert!(!rules.plan().is_folded());
    let mut child = RulesBuilder::new();
    child.merge(&rules).unwrap();
    assert!(!child.build().plan().is_folded());
}

/// `initcol`, `setsid`, `setuid` and `setrsc` run on every match of their
/// rule, whatever becomes of the chain: a chain that has one is not
/// decided when the rules load.
#[test]
fn a_chain_that_names_a_record_is_not_folded_away() {
    for action in ["initcol:ip=folded-chain", "setsid:abc", "setuid:abc", "setrsc:abc"] {
        let conf = format!(
            r#"
            SecRuleEngine On
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.track=1"
            SecRule TX:track "@eq 1" "id:2,phase:1,pass,nolog,{action},chain"
                SecRule TX:other "@eq 1" "t:none"
            SecRule ARGS "@rx a" "id:3,phase:1,deny"
            "#
        );
        assert_eq!(folded(&conf).unwrap(), ["assign 1 track=1 pass", "rule 2", "rule 3"], "{action}");
    }
    // Nor is a rule alone that has one.
    let alone = r#"
        SecAction "id:1,phase:1,pass,nolog,initcol:ip=folded-chain,setvar:tx.track=1"
        SecRule TX:track "@eq 0" "id:2,phase:1,pass,nolog,setsid:abc"
        SecRule ARGS "@rx a" "id:3,phase:1,deny"
    "#;
    assert_eq!(folded(alone), None);
    let conf = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,nolog,setvar:tx.track=1"
        SecRule TX:track "@eq 1" "id:2,phase:1,pass,nolog,initcol:ip=folded-chain,chain"
            SecRule TX:other "@eq 1" "t:none"
    "#;
    for folding in [Folding::Never, Folding::Unlogged] {
        let rules = rules(conf, folding);
        let ms = ModSecurity::new();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("127.0.0.1", 1234, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        assert_eq!(t.collections.ip.key(), b"folded-chain", "{folding:?}");
    }
}
