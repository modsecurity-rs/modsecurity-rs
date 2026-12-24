//! `SecGeoLookupDb` and `SecAsnLookupDb`.

use crate::instance::ModSecurity;
use crate::rules_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;

fn db() -> String {
    format!("{}/../../test/test-cases/data/GeoIP2-City-Test.mmdb", env!("CARGO_MANIFEST_DIR"))
}

/// `REMOTE_ADDR` 200.249.12.31 (Brazil in the test database) matched
/// against `@geoLookup`.
const RULE: &str = "SecRuleEngine On\nSecRule REMOTE_ADDR \"@geoLookup\" \"id:1,phase:1,deny,status:403\"\n";

fn denied(rules: &Rules) -> bool {
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    t.process_connection("200.249.12.31", 12345, "127.0.0.1", 80);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    t.intervention().is_some_and(|it| it.status == 403)
}

#[test]
fn each_rule_set_has_its_own_database() {
    let mut with_db = RulesBuilder::new();
    with_db.load(&format!("SecGeoLookupDb {}\n{}", db(), RULE)).unwrap();
    assert!(with_db.properties.settings.geo_db.is_some());
    let with_db = with_db.build();
    assert!(denied(&with_db));

    // C++ would use the database another rule set loaded.
    let mut without_db = RulesBuilder::new();
    without_db.load(RULE).unwrap();
    assert!(without_db.properties.settings.geo_db.is_none());
    let without_db = without_db.build();
    assert!(!denied(&without_db));

    // Merged rule sets inherit it (nginx locations from their parents).
    let mut parent = RulesBuilder::new();
    parent.load(&format!("SecGeoLookupDb {}\n", db())).unwrap();
    let mut child = RulesBuilder::new();
    child.load(RULE).unwrap();
    let parent = parent.build();
    child.merge(&parent).unwrap();
    assert!(std::sync::Arc::ptr_eq(
        child.properties.settings.geo_db.as_ref().unwrap(),
        parent.properties.settings.geo_db.as_ref().unwrap()
    ));
    let child = child.build();
    assert!(denied(&child));
}

#[test]
fn a_failed_database_after_one_that_opened() {
    // A file that is not a database.
    let bad = format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR"));
    // The database that opened stays in use.
    let mut rules = RulesBuilder::new();
    let conf = format!("SecGeoLookupDb {}\nSecGeoLookupDb {}\n{}", db(), bad, RULE);
    rules.load(&conf).unwrap();
    let rules = rules.build();
    assert!(denied(&rules));

    // Alone, it is an error.
    let mut rules = RulesBuilder::new();
    let err = rules.load(&format!("SecGeoLookupDb {}\n", bad)).unwrap_err();
    assert!(err.message().contains(&format!("Failed to load the GeoDB from: {}. Can't open: ", bad)), "{err}");
}
