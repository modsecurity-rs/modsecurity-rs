//! `deny`, `drop`, `pass`, `redirect`, `allow` and `block`, with `status`,
//! and `skip` and `skipAfter`: which rules run, and what the request is
//! answered with.

use crate::engine_tests::support::{has_log, status_of};
use crate::engine_tests::{get, tx};

/// The status and the URL of the intervention of `conf`.
fn intervention(conf: &str, uri: &str) -> Option<(u16, Option<Vec<u8>>)> {
    get(conf, uri, |t| t.intervention().map(|it| (it.status, it.url)))
}

/// What a `SecAction` with these actions answers.
fn status(actions: &str) -> Option<u16> {
    status_of(&format!("SecAction \"id:1,phase:1,{actions}\""), "/")
}

#[test]
fn deny_and_drop() {
    assert_eq!(status("deny"), Some(403));
    assert_eq!(status("drop"), Some(403));
    assert_eq!(status("deny,status:404"), Some(404));
    assert_eq!(status("drop,status:404"), Some(404));
    // `status:200` would let the request through: deny answers 403.
    assert_eq!(status("deny,status:200"), Some(403));

    get("SecAction \"id:1,phase:1,deny\"", "/", |t| {
        assert!(has_log(t, "Running action deny"));
        assert!(t.rule_messages().iter().all(|message| message.is_disruptive()));
    });
    get("SecAction \"id:1,phase:1,drop\"", "/", |t| {
        assert!(has_log(t, "Running action drop [executing deny instead of drop.]"));
    });
}

/// `pass` lets the request through, and forgets the status set so far.
#[test]
fn pass() {
    assert_eq!(status("pass"), None);
    let conf = "SecAction \"id:1,phase:1,pass,status:404\"\nSecAction \"id:2,phase:1,deny\"";
    assert_eq!(status_of(conf, "/"), Some(403));
    assert!(get(conf, "/", |t| has_log(t, "Running action pass")));
}

#[test]
fn redirect() {
    let to = |status: &str| {
        intervention(&format!("SecAction \"id:1,phase:1{status},redirect:https://www.example.com/\""), "/")
    };
    let url = Some(b"https://www.example.com/".to_vec());
    assert_eq!(to(""), Some((302, url.clone())));
    // A 301..307 status is kept, others are replaced.
    assert_eq!(to(",status:301"), Some((301, url.clone())));
    assert_eq!(to(",status:307"), Some((307, url.clone())));
    assert_eq!(to(",status:404"), Some((302, url)));
    // The URL is handed out as raw bytes, unchanged.
    let raw = intervention("SecAction \"id:1,phase:1,redirect:/%{ARGS.to}\"", "/?to=a%ffb");
    assert_eq!(raw, Some((302, Some(b"/a\xffb".to_vec()))));
}

/// `allow:phase` skips the rest of the phase, and not the phases after it.
#[test]
fn allow_phase() {
    let conf = "SecAction \"id:1,phase:1,nolog,allow:phase\"\n\
                SecAction \"id:2,phase:1,deny,status:401\"\n\
                SecAction \"id:3,phase:2,deny,status:402\"";
    get(conf, "/", |t| {
        assert!(t.intervention().is_none());
        assert!(has_log(t, "Dropping the evaluation of upcoming rules in favor of an `allow' action of type: Phase"));
        t.process_request_body();
        assert_eq!(t.intervention().map(|it| it.status), Some(402));
    });
}

/// `block` runs the disruptive action of the phase's `SecDefaultAction`,
/// and nothing happens in a phase without default actions.
#[test]
fn block_runs_default_disruptive_actions() {
    let block = "SecAction \"id:1,phase:1,block\"";
    let default = "SecDefaultAction \"phase:1,log,deny,status:403\"";
    for (conf, status) in [(format!("{default}\n{block}"), Some(403)), (block.to_string(), None)] {
        get(&conf, "/", |t| {
            assert!(has_log(t, "Marking request as disruptive."), "{conf}");
            assert_eq!(t.intervention().map(|it| it.status), status, "{conf}");
        });
    }
}

/// `block` is a disruptive action however it is written: it does not run
/// when the rule engine only detects. (`BLOCK` used to, as in C++: the
/// action was recognised by its name in lower case.)
#[test]
fn block_in_capitals_is_still_disruptive() {
    for block in ["block", "BLOCK", "Block"] {
        let status = |engine: &str| {
            let conf = format!(
                "SecRuleEngine {engine}\nSecDefaultAction \"phase:1,log,deny,status:403\"\n\
                 SecAction \"id:1,phase:1,{block}\""
            );
            status_of(&conf, "/")
        };
        assert_eq!(status("On"), Some(403), "{block}");
        assert_eq!(status("DetectionOnly"), None, "{block}");
    }
}

/// `skip` skips that many rules, `skipAfter` the ones before its marker.
#[test]
fn skip_and_skip_after() {
    let rules = "SecAction \"id:2,phase:1,pass,nolog,setvar:tx.second\"\n\
                 SecAction \"id:3,phase:1,pass,nolog,setvar:tx.third\"\n\
                 SecMarker END_HOST_CHECK\n\
                 SecAction \"id:4,phase:1,pass,nolog,setvar:tx.last\"";
    for (action, ran, message) in [
        ("skip:1", [false, true, true], "Skipping the next 1 rules."),
        ("skip:2", [false, false, true], "Skipping the next 2 rules."),
        ("skipAfter:END_HOST_CHECK", [false, false, true], "Setting skipAfter for: END_HOST_CHECK"),
    ] {
        get(&format!("SecAction \"id:1,phase:1,pass,nolog,{action}\"\n{rules}"), "/", |t| {
            assert_eq!(["second", "third", "last"].map(|key| tx(t, key).is_some()), ran, "{action}");
            assert!(has_log(t, message), "{action}");
        });
    }
}
