//! Rules loaded, merged, skipped and removed.

use crate::phases::Phase;
use crate::rules_set::*;
use crate::transaction::Transaction;

/// A Latin-1 rule: `@rx \xe9t\xe9` ("été" in Latin-1).
const LATIN1_RULES: &[u8] = b"SecRuleEngine On\nSecRule ARGS \"@rx \xe9t\xe9\" \"id:1,phase:1,deny,status:403\"\n";

/// The status a `GET` of `uri` is denied with.
fn denied(rules: &Rules, uri: &[u8]) -> Option<u16> {
    let ms = crate::ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    t.process_connection("127.0.0.1", 1, "127.0.0.1", 80);
    t.process_uri(uri, b"GET", b"1.1");
    t.process_request_headers();
    t.intervention().map(|it| it.status)
}

#[test]
fn rules_that_are_not_utf8_load_and_match_their_bytes() {
    let mut rules = RulesBuilder::new();
    assert_eq!(rules.load_bytes(LATIN1_RULES, "latin1.conf"), Ok(1));
    let rules = rules.build();
    assert_eq!(denied(&rules, b"/?a=%E9t%E9"), Some(403));
    assert_eq!(denied(&rules, b"/?a=%C3%A9t%C3%A9"), None);
}

#[test]
fn a_file_of_rules_that_are_not_utf8_at_a_path_that_is_not_utf8() {
    use std::os::unix::ffi::OsStrExt;
    let dir = std::env::temp_dir().join(format!("modsec-latin1-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(std::ffi::OsStr::from_bytes(b"r\xe8gles.conf"));
    std::fs::write(&path, LATIN1_RULES).unwrap();

    let mut rules = RulesBuilder::new();
    let loaded = rules.load_file(&path);
    let missing = RulesBuilder::new().load_file(&dir.join(std::ffi::OsStr::from_bytes(b"absent\xe8.conf")));
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(loaded, Ok(1));
    let rules = rules.build();
    assert_eq!(denied(&rules, b"/?a=%E9t%E9"), Some(403));
    let missing = missing.unwrap_err();
    assert!(missing.message().starts_with("Failed to open the file: "), "{missing}");
    assert!(missing.message().ends_with("absent\u{fffd}.conf: No such file or directory\n"), "{missing}");
}

/// The status of the intervention after phase 2 for `/?a=x`.
fn status_of(rules: &Rules) -> Option<u16> {
    let ms = crate::ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    t.process_uri(b"/?a=x", b"GET", b"1.1");
    t.process_request_headers();
    t.process_request_body();
    t.intervention().map(|it| it.status)
}

/// A `skipAfter` whose marker is not found skips the rest of its phase
/// only.
#[test]
fn a_skip_after_without_its_marker_ends_with_the_phase() {
    let mut rules = RulesBuilder::new();
    rules
        .load(
            "SecRuleEngine On\n\
             SecAction \"id:1,phase:1,pass,nolog,skipAfter:NOWHERE\"\n\
             SecRule ARGS \"@rx x\" \"id:2,phase:1,deny,status:401\"\n\
             SecRule ARGS \"@rx x\" \"id:3,phase:2,deny,status:403\"\n",
        )
        .unwrap();
    // Rule 2 is skipped; rule 3, in the next phase, is not.
    let rules = rules.build();
    assert_eq!(status_of(&rules), Some(403));
}

/// `ctl:ruleRemoveById` removes rules as `SecRuleRemoveById` does: the
/// first rule of a chain with the chain, any kind of rule. The id of a
/// rule inside a chain removes nothing (it made the chain match).
#[test]
fn ctl_rule_remove_by_id_removes_what_sec_rule_remove_by_id_removes() {
    let load = |rules_text: &str| {
        let mut rules = RulesBuilder::new();
        rules.load(&format!("SecRuleEngine On\n{rules_text}")).unwrap();
        let rules = rules.build();
        status_of(&rules)
    };
    let chain = "SecRule ARGS \"@rx x\" \"id:10,phase:2,deny,status:403,chain\"\n\
                 SecRule ARGS \"@rx nomatch\" \"id:11\"\n";
    assert_eq!(load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=11\"\n{chain}")), None);
    let chain_matches = chain.replace("nomatch", "x");
    assert_eq!(
        load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=11\"\n{chain_matches}")),
        Some(403)
    );
    assert_eq!(load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=10\"\n{chain_matches}")), None);
    let action = "SecAction \"id:2,phase:1,deny,status:403\"\n";
    assert_eq!(load(action), Some(403));
    assert_eq!(load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=2\"\n{action}")), None);
}

/// A `skip` that goes beyond the end of its phase does not skip rules
/// of the next phase.
#[test]
fn a_skip_ends_with_its_phase() {
    let mut rules = RulesBuilder::new();
    rules
        .load(
            "SecRuleEngine On\n\
             SecAction \"id:1,phase:1,pass,nolog,skip:5\"\n\
             SecRule ARGS \"@rx x\" \"id:2,phase:1,deny,status:401\"\n\
             SecRule ARGS \"@rx x\" \"id:3,phase:2,deny,status:403\"\n",
        )
        .unwrap();
    // Rule 2 is skipped; rule 3, in the next phase, is not.
    let rules = rules.build();
    assert_eq!(status_of(&rules), Some(403));
}

/// A marker before the skipping rule does not end the skip, and is not
/// looked for in the next phase, where it comes after rule 3.
#[test]
fn a_skip_after_does_not_reach_a_marker_of_a_later_phase() {
    let mut rules = RulesBuilder::new();
    rules
        .load(
            "SecRuleEngine On\n\
             SecRule ARGS \"@rx x\" \"id:3,phase:2,deny,status:403\"\n\
             SecMarker END\n\
             SecAction \"id:1,phase:1,pass,nolog,skipAfter:END\"\n",
        )
        .unwrap();
    let rules = rules.build();
    assert_eq!(status_of(&rules), Some(403));
}

/// A merged rule set keeps the `SecDefaultAction` of the configuration
/// it is merged into for a phase that has one, and takes the other's
/// for the other phases.
#[test]
fn merged_default_actions_come_from_one_configuration() {
    let rule = "SecRuleEngine On\nSecRule ARGS \"@rx x\" \"id:1,phase:2,block\"\n";
    let mut child = RulesBuilder::new();
    child.load(&format!("SecDefaultAction \"phase:2,log,deny,status:403\"\n{rule}")).unwrap();
    let mut parent = RulesBuilder::new();
    parent.load("SecDefaultAction \"phase:2,log,pass\"\n").unwrap();
    let parent = parent.build();
    child.merge(&parent).unwrap();
    let child = child.build();
    assert_eq!(status_of(&child), Some(403));
    assert_eq!(child.properties.default_actions[Phase::RequestBody.index()].actions.len(), 3, "log, deny, status");

    // Without one of its own, the child takes the parent's.
    let mut child = RulesBuilder::new();
    child.load(rule).unwrap();
    let mut parent = RulesBuilder::new();
    parent.load("SecDefaultAction \"phase:2,log,deny,status:401\"\n").unwrap();
    let parent = parent.build();
    child.merge(&parent).unwrap();
    let child = child.build();
    assert_eq!(status_of(&child), Some(401));
}

/// A configuration loaded in pieces into one rule set (several
/// `modsecurity_rules*` directives of one nginx context) is one
/// configuration: a later setting replaces an earlier one, as in one
/// file, and a piece that fails to load changes nothing.
#[test]
fn a_later_load_replaces_the_settings_of_an_earlier_one() {
    let deny = "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,status:403\"\n";
    let loaded = |pieces: &[&str]| {
        let mut rules = RulesBuilder::new();
        for piece in pieces {
            rules.load(piece).unwrap();
        }
        status_of(&rules.build())
    };
    assert_eq!(loaded(&["SecRuleEngine DetectionOnly\n", &format!("SecRuleEngine On\n{deny}")]), Some(403));
    assert_eq!(loaded(&[&format!("SecRuleEngine On\n{deny}"), "SecRuleEngine DetectionOnly\n"]), None);
    // A limit too: with two arguments kept, rule 2 sees two.
    let two = "SecArgumentsLimit 1\nSecRule &ARGS \"@eq 1\" \"id:2,phase:1,deny,status:403\"\n";
    assert_eq!(loaded(&["SecRuleEngine On\nSecArgumentsLimit 1000\n", two]), Some(403));

    // The second piece has a rule with the id of the first: it fails,
    // and neither its `SecRuleEngine Off` nor its other rule is taken.
    let mut rules = RulesBuilder::new();
    rules.load(&format!("SecRuleEngine On\n{deny}")).unwrap();
    rules.load(&format!("SecRuleEngine Off\nSecAction \"id:9,phase:1,allow\"\n{deny}")).unwrap_err();
    assert_eq!(status_of(&rules.build()), Some(403));

    // A configuration merged into another (a location into its server)
    // keeps what it sets.
    let mut inner = RulesBuilder::new();
    inner.load(&format!("SecRuleEngine On\n{deny}")).unwrap();
    let mut outer = RulesBuilder::new();
    outer.load("SecRuleEngine DetectionOnly\n").unwrap();
    inner.merge(&outer.build()).unwrap();
    assert_eq!(status_of(&inner.build()), Some(403));
}

/// A second `SecDefaultAction` for a phase is refused in a later load
/// into the same rule set as it is within one load.
#[test]
fn default_actions_once_per_phase_across_loads() {
    let mut rules = RulesBuilder::new();
    rules.load("SecDefaultAction \"phase:2,log,deny,status:403\"\n").unwrap();
    // Another phase is fine.
    rules.load("SecDefaultAction \"phase:1,log,pass\"\n").unwrap();
    let error = rules.load("SecDefaultAction \"phase:2,log,pass\"\n").unwrap_err();
    assert!(
        error.message().contains(
            "SecDefaultActions can only be placed once per phase and configuration context. Phase 2 was informed already."
        ),
        "{error}"
    );
    // The first one stays.
    rules.load("SecRuleEngine On\nSecRule ARGS \"@rx x\" \"id:1,phase:2,block\"\n").unwrap();
    let rules = rules.build();
    assert_eq!(status_of(&rules), Some(403));
}
