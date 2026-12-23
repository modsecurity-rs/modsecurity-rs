//! What the tests of the plan run and compare: a request and how a server
//! runs it ([`Scenario`]), everything a transaction lets see ([`Seen`]) and
//! OWASP CRS ([`crs`]).

use crate::collection::Persistent;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::audit_log::{Parts, format};
use crate::instance::{ModSecurity, ServerLogEntry, ServerLogFormat};
use crate::rules_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;
use modsecurity_collections::KeyExclusions;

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
    t.collections.tx.resolve_names(None, &mut values, &KeyExclusions::default());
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
    let mut t = Transaction::with_id(&ms, rules, "scenario", None);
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
        let named = [
            &t.collections.persistent(Persistent::Ip),
            &t.collections.persistent(Persistent::Session),
            &t.collections.persistent(Persistent::User),
            &t.collections.persistent(Persistent::Resource),
        ]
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
pub(super) fn crs(dir: &Path, after_setup: &str) -> Rules {
    let mut rules = RulesBuilder::new();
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
