//! `SecAsnLookupDb`.

use crate::instance::ModSecurity;
use crate::rules_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;

fn data(file: &str) -> String {
    format!("{}/../../test/test-cases/data/{file}", env!("CARGO_MANIFEST_DIR"))
}

/// The `GEO` entries copied to TX, as a configuration gives them to
/// nginx (`$modsecurity_tx_asn`).
const RULES: &str = "SecRuleEngine On\n\
    SecRule REMOTE_ADDR \"@geoLookup\" \"id:1,phase:1,pass,nolog,\
    setvar:tx.asn=%{GEO.ASN},setvar:tx.asn_org=%{GEO.ASN_ORG},setvar:tx.country=%{GEO.COUNTRY_CODE},\
    setvar:tx.matched=1\"\n";

/// TX:matched, TX:asn, TX:asn_org and TX:country after a request from
/// `address`.
fn lookup(rules: &Rules, address: &str) -> [Option<String>; 4] {
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    t.process_connection(address, 12345, "127.0.0.1", 80);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    ["matched", "asn", "asn_org", "country"]
        .map(|key| t.tx_var(key.as_bytes()).map(|v| String::from_utf8(v.to_vec()).unwrap()))
}

/// The TX values of a rule that matched (a missing `GEO` entry gives an
/// empty value).
fn some(values: [&str; 4]) -> [Option<String>; 4] {
    values.map(|v| Some(v.to_string()))
}

#[test]
fn the_asn_database_alone() {
    let mut rules = RulesBuilder::new();
    rules.load(&format!("SecAsnLookupDb {}\n{RULES}", data("GeoLite2-ASN-Test.mmdb"))).unwrap();
    let rules = rules.build();
    assert_eq!(lookup(&rules, "1.0.0.1"), some(["1", "15169", "Google Inc.", ""]));
    assert_eq!(lookup(&rules, "2001:1700::1"), some(["1", "6730", "Sunrise Communications AG", ""]));
    // An entry with a number and no organization.
    assert_eq!(lookup(&rules, "12.81.96.1"), some(["1", "7018", "", ""]));
    // Not in the database: no match.
    assert_eq!(lookup(&rules, "10.0.0.1"), [None, None, None, None]);
}

#[test]
fn both_databases() {
    let mut rules = RulesBuilder::new();
    let conf = format!(
        "SecGeoLookupDb {}\nSecAsnLookupDb {}\n{RULES}",
        data("GeoIP2-City-Test.mmdb"),
        data("GeoLite2-ASN-Test.mmdb")
    );
    rules.load(&conf).unwrap();
    // In the city database only, and in the ASN database only.
    let rules = rules.build();
    assert_eq!(lookup(&rules, "200.249.12.31"), some(["1", "", "", "BR"]));
    assert_eq!(lookup(&rules, "81.128.0.1"), some(["1", "2856", "BTnet UK Regional network", ""]));
    assert_eq!(lookup(&rules, "10.0.0.1"), [None, None, None, None]);
}

/// A merged rule set takes the database (an nginx location from its
/// server), and the database is not a geolocation one.
#[test]
fn a_merged_rule_set_takes_it() {
    let mut parent = RulesBuilder::new();
    parent.load(&format!("SecAsnLookupDb {}\n", data("GeoLite2-ASN-Test.mmdb"))).unwrap();
    let mut child = RulesBuilder::new();
    child.load(RULES).unwrap();
    let parent = parent.build();
    child.merge(&parent).unwrap();
    assert!(child.properties.settings.geo_db.is_none());
    let child = child.build();
    assert_eq!(lookup(&child, "1.0.0.1")[1].as_deref(), Some("15169"));
}
