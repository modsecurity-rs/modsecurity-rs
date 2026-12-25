//! [`Inspection`](crate::inspection).

use crate::RulesBuilder;
use crate::audit_log::{AuditEngine, AuditLog, AuditLogType, Parts};
use crate::inspection::*;
use crate::instance::ModSecurity;
use crate::rule_set::Rules;
use std::net::SocketAddr;

const ADDRESS: &str = "192.0.2.7:4711";

fn rules(conf: &str) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.load(&format!("SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n{conf}")).unwrap();
    rules.build()
}

/// Runs a whole exchange; the stage at which the rules interrupted
/// it, with the status.
fn run(rules: &Rules) -> Result<(), (&'static str, u16)> {
    let engine = ModSecurity::new();
    let at = |stage: &'static str| move |b: Blocked<'_>| (stage, b.intervention().status);
    let address = ADDRESS.parse().unwrap();
    let head = Inspection::new(&engine, rules).connection(address, address).map_err(at("connection"))?;
    let body = head
        .request_head(b"POST", b"/path?q=1", b"1.1", [("Host", "example.com"), ("Content-Type", "text/plain")])
        .map_err(at("request head"))?;
    let body = body.write(b"request ").map_err(at("request body"))?;
    let response = body.write(b"body").and_then(RequestBody::finish).map_err(at("request body"))?;
    let response_body =
        response.response_head(200, "HTTP 1.1", [("Content-Type", "text/plain")]).map_err(at("response head"))?;
    assert!(response_body.is_inspected());
    response_body.write(b"response body").and_then(ResponseBody::finish).map_err(at("response body"))
}

#[test]
fn each_stage_can_block() {
    assert_eq!(run(&rules("")), Ok(()));
    for (rule, stage) in [
        ("SecRule REMOTE_ADDR \"@ipMatch 192.0.2.0/24\" \"id:1,phase:1,deny,status:401\"", "request head"),
        ("SecRule REQUEST_HEADERS:Host \"@streq example.com\" \"id:1,phase:1,deny,status:401\"", "request head"),
        ("SecRule REQUEST_BODY \"@contains body\" \"id:1,phase:2,deny,status:401\"", "request body"),
        ("SecRule RESPONSE_STATUS \"@eq 200\" \"id:1,phase:3,deny,status:401\"", "response head"),
        ("SecRule RESPONSE_BODY \"@contains response\" \"id:1,phase:4,deny,status:401\"", "response body"),
    ] {
        assert_eq!(run(&rules(rule)), Err((stage, 401)), "{rule}");
    }
    // A body over a limit that rejects is refused as it is written.
    assert_eq!(run(&rules("SecRequestBodyLimit 10\nSecRequestBodyLimitAction Reject")), Err(("request body", 403)));
}

/// A response whose content type `SecResponseBodyMimeType` leaves out
/// is not wanted: the transaction would not keep it.
#[test]
fn a_response_type_that_is_not_listed_is_not_wanted() {
    let wanted = |conf: &str, content_type: &str| {
        let engine = ModSecurity::new();
        let rules = rules(conf);
        let address = ADDRESS.parse().unwrap();
        let head = Inspection::new(&engine, &rules).connection(address, address).unwrap();
        let body = head.request_head(b"GET", b"/", b"1.1", [("Host", "example.com")]).unwrap();
        let response = body.finish().unwrap();
        response.response_head(200, "HTTP 1.1", [("Content-Type", content_type)]).unwrap().is_inspected()
    };
    assert!(wanted("", "text/html"));
    assert!(wanted("SecResponseBodyMimeType text/plain", "text/plain; charset=utf-8"));
    assert!(!wanted("SecResponseBodyMimeType text/plain", "text/html"));
    assert!(!wanted("SecResponseBodyAccess Off\nSecResponseBodyMimeType text/plain", "text/plain"));
}

/// The logging phase runs once, wherever the exchange ends: the audit
/// log has one entry with the status that was answered.
#[test]
fn the_exchange_is_logged_where_it_ends() {
    let dir = std::env::temp_dir().join(format!("msrs-inspection-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let logged = |name: &str, conf: &str, end: &dyn Fn(&ModSecurity, &Rules)| {
        let file = dir.join(name);
        let mut rules = rules(conf);
        let mut audit = AuditLog::default();
        audit.engine = Some(AuditEngine::On);
        audit.log_type = Some(AuditLogType::Serial);
        audit.parts = Some(Parts::from_letters("ABFHZ"));
        audit.log = Some(file.to_str().unwrap().into());
        rules.properties.audit_log.merge(&audit).unwrap();
        end(&ModSecurity::new(), &rules);
        let log = std::fs::read_to_string(&file).unwrap();
        (log.matches("-A--").count(), log)
    };
    fn head<'a>(engine: &'a ModSecurity, rules: &'a Rules) -> Result<RequestBody<'a>, Blocked<'a>> {
        let address: SocketAddr = ADDRESS.parse().unwrap();
        let head = Inspection::new(engine, rules).connection(address, address).unwrap();
        head.request_head(b"GET", b"/", b"1.1", [("Host", "example.com")])
    }

    // Blocked: the status of the intervention.
    let deny = "SecRule REQUEST_URI \"@streq /\" \"id:1,phase:1,deny,status:418\"";
    let (entries, log) = logged("blocked", deny, &|engine, rules| {
        let blocked = head(engine, rules).unwrap_err();
        assert_eq!(blocked.transaction().rule_messages().len(), 1);
    });
    assert_eq!(entries, 1);
    assert!(log.contains("HTTP/1.1 418"), "{log}");

    // Aborted by the server.
    let (entries, log) = logged("aborted", "", &|engine, rules| head(engine, rules).unwrap().abort(502));
    assert_eq!(entries, 1);
    assert!(log.contains("HTTP/1.1 502"), "{log}");

    // Abandoned (the client went away), and completed.
    assert_eq!(logged("abandoned", "", &|engine, rules| drop(head(engine, rules))).0, 1);
    let (entries, _) = logged("completed", "", &|engine, rules| {
        let response = head(engine, rules).unwrap().finish().unwrap();
        response.response_head(204, "HTTP 1.1", [("Server", "x")]).unwrap().finish().unwrap();
    });
    assert_eq!(entries, 1);
    std::fs::remove_dir_all(&dir).unwrap();
}
