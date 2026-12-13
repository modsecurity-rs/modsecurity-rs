//! `SecOpenApiSpec` and the `OPENAPI_*` variables, on transactions.

use crate::instance::ModSecurity;
use crate::intervention::PendingIntervention;
use crate::rules_set::RulesSet;
use crate::transaction::Transaction;

/// The document of the tests (`test/test-cases/data/openapi-pets.yaml`).
const PETS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/test-cases/data/openapi-pets.yaml");

fn rules(conf: &str) -> RulesSet {
    let mut rules = crate::test_support::rules();
    let conf = format!("SecRuleEngine On\nSecRequestBodyAccess On\nSecOpenApiSpec {PETS}\n{conf}");
    rules.load(&conf).unwrap_or_else(|e| panic!("{conf}: {e}"));
    rules
}

/// Runs a request up to (and including) the request body phase, as a
/// connector does: it stops at the first intervention, which is kept in
/// `t.outcome`.
fn run<'a>(
    ms: &'a ModSecurity,
    rules: &'a RulesSet,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Transaction<'a> {
    let mut t = Transaction::new(ms, rules, None);
    t.process_connection("10.0.0.1", 1234, "10.0.0.2", 80);
    t.process_uri(uri.as_bytes(), method.as_bytes(), b"1.1");
    for (k, v) in headers {
        t.add_request_header(k.as_bytes(), v.as_bytes());
    }
    t.process_request_headers();
    if !matches!(t.outcome.intervention, PendingIntervention::Disruptive { .. }) {
        t.append_request_body(body);
        t.process_request_body();
    }
    t
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// `OPENAPI_VIOLATIONS`, as `key=value` in the order they were found.
fn violations(t: &Transaction<'_>) -> Vec<String> {
    let mut values = Vec::new();
    t.vars.openapi_violations.resolve(&mut values);
    values.iter().map(|v| format!("{}={}", text(v.key()), text(v.value()))).collect()
}

/// The variables in one line: unmatched, operation, error, violations.
fn summary(t: &Transaction<'_>) -> (String, String, String, Vec<String>) {
    (
        text(t.vars.openapi_unmatched.value()),
        text(t.vars.openapi_operation.value()),
        text(t.vars.openapi_error.value()),
        violations(t),
    )
}

const KEY: (&str, &str) = ("X-Api-Key", "k");
const JSON: (&str, &str) = ("Content-Type", "application/json");

#[test]
fn a_conforming_request_has_no_violations() {
    let ms = ModSecurity::new();
    let rules = rules("");
    let t = run(&ms, &rules, "GET", "/pets?limit=10", &[KEY], b"");
    assert_eq!(summary(&t), ("".into(), "/pets".into(), "0".into(), vec![]));
    assert_eq!(t.vars.openapi_error_msg.value(), b"");

    let t = run(&ms, &rules, "POST", "/pets", &[JSON], br#"{"name": "Rex", "age": 3}"#);
    assert_eq!(summary(&t), ("".into(), "/pets".into(), "0".into(), vec![]));

    let t = run(&ms, &rules, "GET", "/pets/12", &[("Cookie", "session=00ff")], b"");
    assert_eq!(summary(&t), ("".into(), "/pets/{petId}".into(), "0".into(), vec![]));
}

#[test]
fn an_unmatched_request_is_reported_and_not_validated() {
    let ms = ModSecurity::new();
    let rules = rules("");
    let t = run(&ms, &rules, "GET", "/owners?limit=x", &[], b"");
    assert_eq!(summary(&t), ("path".into(), "".into(), "".into(), vec![]));
    let t = run(&ms, &rules, "DELETE", "/pets", &[], b"");
    assert_eq!(summary(&t), ("method".into(), "".into(), "".into(), vec![]));
}

#[test]
fn parameter_violations() {
    let ms = ModSecurity::new();
    let rules = rules("");
    let t = run(&ms, &rules, "GET", "/pets?limit=many", &[], b"");
    let (unmatched, operation, error, found) = summary(&t);
    assert_eq!((unmatched.as_str(), operation.as_str(), error.as_str()), ("", "/pets", "1"));
    assert_eq!(found, ["query:limit=invalid_type:expected:integer", "header:X-Api-Key=missing_required"]);
    let msg = text(t.vars.openapi_error_msg.value());
    assert_eq!(msg.split("; ").count(), 2, "{msg}");

    let t = run(&ms, &rules, "GET", "/pets?limit=1000", &[KEY], b"");
    assert_eq!(violations(&t), ["query:limit=constraint_violation:maximum"]);

    let t = run(&ms, &rules, "GET", "/pets/rex", &[("Cookie", "session=xyz")], b"");
    assert_eq!(
        violations(&t),
        ["path:petId=invalid_type:expected:integer", "cookie:session=constraint_violation:pattern_no_match"]
    );
}

#[test]
fn body_violations() {
    let ms = ModSecurity::new();
    let rules = rules("");
    let t = run(&ms, &rules, "POST", "/pets", &[JSON], br#"{"age": -1}"#);
    assert_eq!(text(t.vars.openapi_error.value()), "1");
    assert_eq!(violations(&t), ["body:/name=missing_required", "body:/age=constraint_violation:minimum"]);

    let t = run(&ms, &rules, "POST", "/pets", &[JSON], b"{");
    assert_eq!(violations(&t), ["body:=invalid_syntax:invalid_json"]);

    let t = run(&ms, &rules, "POST", "/pets", &[("Content-Type", "text/plain")], b"x");
    assert_eq!(violations(&t), ["header:content-type=unsupported_media_type:unsupported"]);

    let t = run(&ms, &rules, "POST", "/pets", &[JSON], b"");
    assert_eq!(violations(&t), ["body:=missing_required"]);
}

#[test]
fn a_body_over_the_limit_is_not_validated() {
    let ms = ModSecurity::new();
    let rules = rules("SecRequestBodyLimit 8\nSecRequestBodyLimitAction ProcessPartial");
    let t = run(&ms, &rules, "POST", "/pets", &[JSON], br#"{"name": "Rex"}"#);
    assert_eq!(violations(&t), ["body:=body_size"]);
    assert_eq!(text(t.vars.openapi_error.value()), "1");
}

#[test]
fn the_body_is_not_validated_when_the_rules_do_not_see_it() {
    let ms = ModSecurity::new();
    let rules = rules("SecRequestBodyAccess Off");
    let t = run(&ms, &rules, "POST", "/pets", &[JSON], b"{");
    assert_eq!(summary(&t), ("".into(), "/pets".into(), "0".into(), vec![]));
}

#[test]
fn rules_see_the_variables() {
    let ms = ModSecurity::new();
    let rules = rules(
        "SecRule OPENAPI_UNMATCHED \"@streq path\" \"id:1,phase:1,deny,status:404\"\n\
         SecRule OPENAPI_VIOLATIONS:/^query:/ \"@rx ^invalid_type\" \"id:2,phase:1,deny,status:400\"\n\
         SecRule OPENAPI_ERROR \"@eq 1\" \"id:3,phase:2,deny,status:422\"",
    );
    let status = |method, uri, headers: &[(&str, &str)], body: &[u8]| {
        run(&ms, &rules, method, uri, headers, body).intervention().map(|it| it.status)
    };
    assert_eq!(status("GET", "/owners", &[KEY], b""), Some(404));
    assert_eq!(status("GET", "/pets?limit=x", &[KEY], b""), Some(400));
    assert_eq!(status("POST", "/pets", &[JSON], b"[]"), Some(422));
    assert_eq!(status("GET", "/pets?limit=2", &[KEY], b""), None);
}

#[test]
fn without_a_document_the_variables_are_empty() {
    let ms = ModSecurity::new();
    let mut rules = crate::test_support::rules();
    rules.load("SecRuleEngine On\nSecRequestBodyAccess On").unwrap();
    let t = run(&ms, &rules, "GET", "/pets?limit=x", &[], b"");
    assert_eq!(summary(&t), ("".into(), "".into(), "".into(), vec![]));
}

#[test]
fn a_json_document() {
    let dir = std::env::temp_dir().join(format!("modsecurity-openapi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("spec.json");
    std::fs::write(
        &file,
        r#"{"openapi": "3.0.3", "info": {"title": "t", "version": "1"},
            "paths": {"/a": {"get": {"responses": {"200": {"description": "ok"}}}}}}"#,
    )
    .unwrap();
    let mut rules = RulesSet::new();
    rules.load(&format!("SecRuleEngine On\nSecOpenApiSpec {}", file.display())).unwrap();
    let ms = ModSecurity::new();
    let t = run(&ms, &rules, "GET", "/a", &[], b"");
    assert_eq!(t.vars.openapi_operation.value(), b"/a");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_document_that_does_not_load_is_a_configuration_error() {
    let mut rules = RulesSet::new();
    let error = rules.load("SecOpenApiSpec /nonexistent/spec.yaml").unwrap_err().to_string();
    assert!(error.contains("/nonexistent/spec.yaml"), "{error}");

    let mut rules = RulesSet::new();
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let error = rules.load(&format!("SecOpenApiSpec {file}")).unwrap_err().to_string();
    assert!(error.contains("Failed to load the OpenAPI document"), "{error}");
}
