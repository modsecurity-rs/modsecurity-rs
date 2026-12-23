//! `ctl`: what it changes for the rest of the transaction.

use crate::audit_log::{AuditLogStatus, Parts, PartsChange};
use crate::engine_tests::{get, status};
use crate::rules_set::properties::{ParseXmlIntoArgs, RuleEngine};
use crate::test_support::has_log;
use crate::transaction::{BodyProcessor, Transaction};

/// What `look` sees after a rule with these `ctl` actions.
fn after(options: &[&str], look: impl FnOnce(&mut Transaction<'_>)) {
    let options: String = options.iter().map(|option| format!(",ctl:{option}")).collect();
    get(&format!("SecAction \"id:1,phase:1,pass,nolog{options}\""), "/", look);
}

#[test]
fn settings() {
    after(&["ruleEngine=DetectionOnly"], |t| {
        assert_eq!(t.ctl.rule_engine, Some(RuleEngine::DetectionOnly));
        assert!(has_log(t, "Setting SecRuleEngine to DetectionOnly as requested by a ctl:ruleEngine action"));
    });
    after(&["auditEngine=RelevantOnly"], |t| {
        assert_eq!(t.ctl.audit_engine, Some(AuditLogStatus::RelevantOnly));
        assert!(has_log(t, "Setting SecAuditEngine to 3 as requested by a ctl:auditEngine action"));
    });
    after(&["parseXmlIntoArgs=OnlyArgs"], |t| {
        assert_eq!(t.ctl.parse_xml_into_args, Some(ParseXmlIntoArgs::OnlyArgs));
        assert!(has_log(t, "Setting SecParseXmlIntoArgs to OnlyArgs as requested by a ctl:parseXmlIntoArgs action"));
    });
    after(&["requestBodyAccess=Off"], |t| assert_eq!(t.ctl.request_body_access, Some(false)));
    after(&["requestBodyAccess=Off", "requestBodyAccess=On"], |t| {
        assert_eq!(t.ctl.request_body_access, Some(true));
    });
    after(&["auditLogParts=+E", "auditLogParts=-HK"], |t| {
        let changes = [(PartsChange::Add, Parts::E), (PartsChange::Remove, Parts::H | Parts::K)];
        assert_eq!(t.ctl.audit_log_modifier, changes);
    });
}

#[test]
fn request_body_processor() {
    after(&["requestBodyProcessor=JSON"], |t| {
        assert_eq!(t.body.chosen, Some(BodyProcessor::Json));
        assert_eq!(t.vars.reqbody_processor.value(), b"JSON");
    });
    after(&["requestBodyProcessor=JSON", "requestBodyProcessor=XML"], |t| {
        assert_eq!(t.body.chosen, Some(BodyProcessor::Xml));
    });
    after(&["requestBodyProcessor=URLENCODED"], |t| {
        assert_eq!(t.body.from_content_type, Some(BodyProcessor::UrlEncoded));
        assert_eq!(t.vars.reqbody_processor.value(), b"URLENCODED");
    });
}

#[test]
fn removals() {
    let options = [
        "ruleRemoveById=1",
        "ruleRemoveById=10-20",
        "ruleRemoveByTag=attack-sqli",
        "ruleRemoveTargetById=981260;ARGS:foo",
        "ruleRemoveTargetByTag=CRS;REQUEST_HEADERS:x",
    ];
    after(&options, |t| {
        assert_eq!(t.ctl.rule_remove_by_id, [1..=1, 10..=20]);
        assert_eq!(t.ctl.rule_remove_by_tag, ["attack-sqli"]);
        assert_eq!(t.ctl.rule_remove_target_by_id, [(981260, "ARGS:foo".to_string())]);
        assert_eq!(t.ctl.rule_remove_target_by_tag, [("CRS".to_string(), "REQUEST_HEADERS:x".to_string())]);
    });
}

/// The status a request for `uri` gets when rule 10 runs `ctl:{ctl}`
/// before rule 20, which denies any argument. Rule 20's tag is
/// `attack-sqli` once expanded.
fn status_after(ctl: &str, uri: &str) -> Option<u16> {
    let conf = format!(
        "SecAction \"id:5,phase:1,pass,nolog,setvar:tx.kind=sqli\"\n\
         SecAction \"id:10,phase:1,pass,nolog,ctl:{ctl}\"\n\
         SecRule ARGS \"@rx .\" \"id:20,phase:1,deny,status:403,tag:'attack-%{{tx.kind}}'\"\n"
    );
    status(&conf, uri)
}

#[test]
fn what_is_removed() {
    assert_eq!(status_after("ruleRemoveById=21", "/?a=1"), Some(403));
    assert_eq!(status_after("ruleRemoveById=15-25", "/?a=1"), None);
    // The tag as it expands in the transaction.
    assert_eq!(status_after("ruleRemoveByTag=attack-sqli", "/?a=1"), None);
    assert_eq!(status_after("ruleRemoveByTag=attack-xss", "/?a=1"), Some(403));
    // A target name, ignoring case; the other arguments stay.
    assert_eq!(status_after("ruleRemoveTargetById=20;args:A", "/?a=1"), None);
    assert_eq!(status_after("ruleRemoveTargetById=20;ARGS:a", "/?a=1&b=2"), Some(403));
    assert_eq!(status_after("ruleRemoveTargetById=21;ARGS:a", "/?a=1"), Some(403));
    assert_eq!(status_after("ruleRemoveTargetByTag=attack-sqli;ARGS:a", "/?a=1"), None);
    assert_eq!(status_after("ruleRemoveTargetByTag=attack-xss;ARGS:a", "/?a=1"), Some(403));
}

/// A target is removed under the name rules give it, in any case. (A
/// removal of `UNIQUE_ID` did not reach the values of `UNIQUE_ID`, which
/// have another name.)
#[test]
fn a_target_is_removed_under_the_name_rules_give_it() {
    let status_without = |target: &str| {
        let conf = format!(
            "SecAction \"id:10,phase:1,pass,nolog,ctl:ruleRemoveTargetById=20;{target}\"\n\
             SecRule UNIQUE_ID \"@rx .\" \"id:20,phase:1,deny,status:403\""
        );
        status(&conf, "/")
    };
    assert_eq!(status_without("ARGS:a"), Some(403));
    assert_eq!(status_without("UNIQUE_ID"), None);
    assert_eq!(status_without("unique_id"), None);
}
