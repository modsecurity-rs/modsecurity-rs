//! `SecRuleUpdate*` and the removals of targets.

use crate::engine_tests::support::status_of;
use crate::rules_set::plan::*;
use crate::rules_set::{Rules, RulesBuilder};
use modsecurity_seclang::values::Phase;

fn rules(conf: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load(conf).unwrap();
    rules.build()
}

/// `SecRuleUpdateActionById` replaces the rule's disruptive action
/// only with another one. (In C++ any action it adds, a `tag` for
/// instance, switches the rule's disruptive action off.)
#[test]
fn an_update_replaces_the_disruptive_action_only_with_another() {
    let status = |update: &str| {
        let rule = "SecRule REQUEST_URI \"@contains x\" \"id:1,phase:1,deny,status:403\"";
        status_of(&format!("{rule}\n{update}"), "/x")
    };
    assert_eq!(status(""), Some(403));
    assert_eq!(status("SecRuleUpdateActionById 1 \"tag:'extra'\""), Some(403));
    assert_eq!(status("SecRuleUpdateActionById 1 \"setvar:tx.seen=1,logdata:'x'\""), Some(403));
    assert_eq!(status("SecRuleUpdateActionById 1 \"pass\""), None);
}

/// A `msg`, `logdata` or `severity` of `SecRuleUpdateActionById` takes
/// the place of the rule's own; what the update does not name stays.
#[test]
fn an_update_replaces_msg_logdata_and_severity() {
    // The message, data and severity of each message of the rule.
    let seen = |rule_actions: &str, update: &str| {
        let rules = rules(&format!(
            "SecRule ARGS \"@rx x\" \"id:1,phase:1,pass,log,{rule_actions}\"\nSecRuleUpdateActionById 1 \"{update}\""
        ));
        let ms = crate::ModSecurity::new();
        let mut t = crate::Transaction::new(&ms, &rules, None);
        t.process_uri(b"/?a=x&b=xx", b"GET", b"1.1");
        t.process_request_headers();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let messages = t.rule_messages().iter().map(|m| (text(m.message()), text(m.data()), m.severity()));
        (messages.collect::<Vec<_>>(), t.outcome.highest_severity)
    };
    let message = |msg: &str, data: &str, severity| (msg.to_string(), data.to_string(), Some(severity));
    let own = "msg:'own',logdata:'own data',severity:2";

    assert_eq!(seen(own, "tag:'t'"), (vec![message("own", "own data", 2)], 2));
    assert_eq!(
        seen(own, "msg:'new %{MATCHED_VAR}',logdata:'new data',severity:5"),
        (vec![message("new xx", "new data", 5)], 5)
    );
    // Each on its own.
    assert_eq!(seen(own, "msg:'new'"), (vec![message("new", "own data", 2)], 2));
    assert_eq!(seen(own, "logdata:'new data'"), (vec![message("own", "new data", 2)], 2));
    assert_eq!(seen(own, "severity:'WARNING'"), (vec![message("own", "own data", 4)], 4));
    // A rule that has none gets the update's.
    assert_eq!(seen("t:none", "msg:'new',severity:5"), (vec![message("new", "", 5)], 5));
    // With multiMatch, every message of the rule.
    let both = vec![message("new", "own data", 5), message("new", "own data", 5)];
    assert_eq!(seen(&format!("multiMatch,{own}"), "msg:'new',severity:5"), (both, 5));

    // The plan has what is left of the rule's own, after the update's.
    let rules = rules(&format!(
        "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,skip:1,{own}\"\n\
         SecRuleUpdateActionById 1 \"msg:'new',pass\""
    ));
    let Step::Rule { chain, .. } = &rules.plan().for_phase(Phase::RequestHeaders)[0] else { panic!("a rule") };
    let names: Vec<&str> = chain[0].actions.on_chain_match.iter().map(|a| a.name()).collect();
    assert_eq!(names, ["msg", "pass", "severity", "logdata", "skip"]);
}

/// Every way of removing a target by its name compares names ignoring
/// case. (`SecRuleUpdateTargetById` and `ctl:ruleRemoveTargetBy...`
/// compared the value's name exactly: `?Password=x` escaped a removal
/// of `ARGS:password`.)
#[test]
fn target_removals_ignore_case() {
    let status = |removal: &str, query: &str| {
        let rule = "SecRule ARGS{} \"@rx x\" \"id:1,phase:1,deny,status:403,tag:'t'\"";
        let conf = match removal.strip_prefix('|') {
            Some(excluded) => rule.replace("{}", &format!("|{excluded}")),
            None => format!("{removal}\n{}", rule.replace("{}", "")),
        };
        status_of(&conf, format!("/?{query}=x"))
    };
    for removal in [
        "|!ARGS:password",
        "SecRuleUpdateTargetById 1 \"!ARGS:password\"",
        "SecRuleUpdateTargetByTag t \"!args:PASSWORD\"",
        "SecAction \"id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetById=1;ARGS:password\"",
        "SecAction \"id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=t;args:password\"",
    ] {
        assert_eq!(status(removal, "Password"), None, "{removal}");
        assert_eq!(status(removal, "PASSWORD"), None, "{removal}");
        assert_eq!(status(removal, "other"), Some(403), "{removal}");
    }
}
