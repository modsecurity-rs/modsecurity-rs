//! The entries of the audit log, and where they are written.

use crate::audit_log::*;
use crate::instance::ModSecurity;
use crate::rule::{Rule, RuleKind};
use crate::rule_message::RuleMessage;
use crate::rule_set::properties::RuleEngine;
use crate::rule_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("msrs-auditlog-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn p(d: &Path, f: &str) -> String {
    d.join(f).to_str().unwrap().to_string()
}

/// Runs one transaction (a POST with two request headers and a 200
/// response) through logging; `f` is called before the logging phase.
fn run(rules: &Rules, id: &str, f: impl FnOnce(&mut Transaction<'_>)) {
    let ms = ModSecurity::new();
    let mut t = Transaction::with_id(&ms, rules, id, None);
    t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
    t.process_uri(b"/a?x=1", b"POST", b"1.1");
    t.add_request_header(b"Host", b"example.com");
    t.add_request_header(b"User-Agent", b"UA");
    t.process_request_headers();
    t.add_response_header(b"Content-Type", b"text/plain");
    t.process_response_headers(200, "HTTP 1.1");
    f(&mut t);
    t.process_logging();
}

fn rules_with(configure: impl FnOnce(&mut AuditLog)) -> Rules {
    let mut rules = RulesBuilder::new();
    rules.properties.settings.rule_engine = Some(RuleEngine::Enabled);
    let mut from = AuditLog::default();
    from.engine = Some(AuditEngine::On);
    from.parts = Some(Parts::from_letters("ABFHZ"));
    configure(&mut from);
    rules.properties.audit_log.merge(&from).unwrap();
    rules.build()
}

/// Replaces the boundary and the date so that entries can be compared.
fn normalize_native(log: &str) -> String {
    log.lines()
        .map(|l| {
            if l.starts_with("---") && l.ends_with("--") && l.len() == 17 {
                format!("---BOUNDARY---{}", &l[14..])
            } else if l.starts_with('[') {
                format!("[DATE]{}", &l[l.find(']').unwrap() + 1..])
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

const NATIVE_ENTRY: &str = "---BOUNDARY---A--\n\
    [DATE] ID 1.2.3.4 1234 5.6.7.8 80\n\
    ---BOUNDARY---B--\n\
    POST /a?x=1 HTTP/1.1\n\
    Host: example.com\n\
    User-Agent: UA\n\
    \n\
    ---BOUNDARY---F--\n\
    HTTP/1.1 200\n\
    Content-Type: text/plain\n\
    \n\
    ---BOUNDARY---H--\n\
    \n\
    ---BOUNDARY---Z--\n\n";

#[test]
fn relevance() {
    let mut a = AuditLog::default();
    assert!(!a.is_relevant_status(500), "no SecAuditLogRelevantStatus");
    a.set_relevant_status("^(?:5|4(?!04))").unwrap();
    assert!(a.is_relevant_status(500));
    assert!(a.is_relevant_status(403));
    assert!(!a.is_relevant_status(404));
    assert!(!a.is_relevant_status(200));

    let d = temp_dir("relevant");
    let log = p(&d, "serial.log");
    let rules = rules_with(|a| {
        a.engine = Some(AuditEngine::RelevantOnly);
        a.set_relevant_status("^5").unwrap();
        a.log = Some(log.clone());
    });
    // 200: not relevant, nothing written.
    run(&rules, "not-relevant", |_| {});
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "");
    // A rule message without noauditlog forces the entry.
    let rule: &'static Rule = Box::leak(Box::new(Rule::new(Default::default(), "file", 1, RuleKind::SecAction)));
    run(&rules, "forced", |t| t.outcome.rule_messages.push(RuleMessage::new(rule)));
    assert!(std::fs::read_to_string(&log).unwrap().contains(" forced 1.2.3.4 "));
    // ... unless it is marked noauditlog.
    run(&rules, "noaudit", |t| {
        let mut m = RuleMessage::new(rule);
        m.audit_log = false;
        t.outcome.rule_messages.push(m);
    });
    assert!(!std::fs::read_to_string(&log).unwrap().contains("noaudit"));
    // A relevant status code.
    run(&rules, "status500", |t| t.http.response_status = 500);
    assert!(std::fs::read_to_string(&log).unwrap().contains(" status500 "));
    // ctl:auditEngine=Off wins over the configuration.
    run(&rules, "ctl-off", |t| {
        t.http.response_status = 500;
        t.ctl.audit_engine = Some(AuditEngine::Off);
    });
    assert!(!std::fs::read_to_string(&log).unwrap().contains("ctl-off"));
    // ctl:auditEngine=On saves a non relevant transaction.
    run(&rules, "ctl-on", |t| t.ctl.audit_engine = Some(AuditEngine::On));
    assert!(std::fs::read_to_string(&log).unwrap().contains(" ctl-on "));
}

#[test]
fn serial_writer() {
    let d = temp_dir("serial");
    let native = p(&d, "serial.log");
    let json = p(&d, "serial.json");
    let rules = rules_with(|a| {
        a.log_type = Some(AuditLogType::Serial);
        a.log = Some(native.clone());
    });
    run(&rules, "id-serial", |_| {});
    let out = std::fs::read_to_string(&native).unwrap();
    assert_eq!(normalize_native(&out) + "\n", NATIVE_ENTRY.replace("ID", "id-serial"));
    // Appends.
    run(&rules, "id-serial2", |_| {});
    assert!(std::fs::read_to_string(&native).unwrap().starts_with(&out));

    let rules = rules_with(|a| {
        a.format = Some(AuditLogFormat::Json);
        a.log = Some(json.clone());
    });
    run(&rules, "id-json", |_| {});
    let out = std::fs::read_to_string(&json).unwrap();
    let date_start = out.find("\"time_stamp\":\"").unwrap() + 14;
    let date_end = date_start + out[date_start..].find("\",\"server_id\"").unwrap();
    let out = format!("{}DATE{}", &out[..date_start], &out[date_end..]);
    assert_eq!(
        out,
        format!(
            "{{\"transaction\":{{\"client_ip\":\"1.2.3.4\",\"time_stamp\":\"DATE\",\"server_id\":\"{}\",\
             \"client_port\":1234,\"host_ip\":\"5.6.7.8\",\"host_port\":80,\"unique_id\":\"id-json\",\
             \"is_interrupted\":false,\"request\":{{\"method\":\"POST\",\"http_version\":\"1.1\",\
             \"hostname\":\"5.6.7.8\",\"uri\":\"/a?x=1\",\"headers\":{{\"Host\":\"example.com\",\
             \"User-Agent\":\"UA\"}}}},\"response\":{{\"http_code\":200,\"headers\":{{\"Content-Type\":\
             \"text/plain\"}}}},\"producer\":{{\"modsecurity\":\"ModSecurity v3.0.19 (Linux)\",\
             \"connector\":\"\",\"secrules_engine\":\"Enabled\",\"components\":[]}},\"messages\":[],\
             \"score_removals\":[]}}}}\n",
            crate::utils::server_id::server_id()
        )
    );
}

/// What follows a NUL byte in a header is logged (C++ writes the
/// header up to it).
#[test]
fn nul_byte_in_a_header() {
    let d = temp_dir("nul");
    let native = p(&d, "nul.log");
    let rules = rules_with(|a| {
        a.log_type = Some(AuditLogType::Serial);
        a.log = Some(native.clone());
    });
    run(&rules, "id-nul", |t| {
        t.add_request_header(b"X-Request", b"before\0after");
        t.add_response_header(b"X-Response", b"before\0after");
    });
    let out = std::fs::read(&native).unwrap();
    let has = |line: &[u8]| out.windows(line.len()).any(|w| w == line);
    assert!(has(b"X-Request: before\0after\n") && has(b"X-Response: before\0after\n"));
}

/// Checks the entry file of a parallel writer and returns its path.
fn check_parallel_entry(storage: &Path, id: &str, t: i64, mode: u32) -> String {
    let day = crate::utils::system::strftime_local(t, "%Y%m%d");
    let minute = crate::utils::system::strftime_local(t, "%Y%m%d-%H%M");
    let second = crate::utils::system::strftime_local(t, "%Y%m%d-%H%M%S");
    let file = storage.join(&day).join(&minute).join(format!("{}-{}", second, id));
    let meta = std::fs::metadata(&file).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, mode);
    file.to_str().unwrap().to_string()
}

fn check_index(index: &str, id: &str, file: &str) {
    let content = std::fs::read_to_string(file).unwrap();
    let md5 = modsecurity_codec::hex::encode(&<md5::Md5 as md5::Digest>::digest(content.as_bytes()));
    let line = std::fs::read_to_string(index).unwrap();
    let after_date = &line[line.find(']').unwrap() + 1..];
    assert!(line.starts_with("example.com 1.2.3.4 - ["), "{}", line);
    assert_eq!(
        after_date,
        format!(" \"POST /a?x=1 HTTP/1.1\" 200 0 - \"UA\" {} - {} 0 {} md5:{}\n", id, file, content.len(), md5)
    );
}

#[test]
fn parallel_writer() {
    // The directories are created with mkdir (umask applies).
    let umask = {
        let m = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
        rustix::process::umask(m);
        m.as_raw_mode()
    };
    let d = temp_dir("parallel");
    let storage = d.join("par");
    let before = crate::utils::system::now();

    // SecAuditLog only: index into SecAuditLog, custom modes.
    let rules = rules_with(|a| {
        a.log_type = Some(AuditLogType::Parallel);
        a.storage_dir = Some(storage.to_str().unwrap().into());
        a.log = Some(p(&d, "index1.log"));
        a.file_mode = Some(0o600);
        a.dir_mode = Some(0o700);
    });
    let ms = ModSecurity::new();
    let t = Transaction::with_id(&ms, &rules, "id-par1", None);
    let ts = t.time_stamp;
    assert!(ts >= before);
    drop(t);
    run(&rules, "id-par1", |t| t.time_stamp = ts);
    assert_eq!(std::fs::metadata(&storage).unwrap().permissions().mode() & 0o777, 0o700 & !umask);
    let file = check_parallel_entry(&storage, "id-par1", ts, 0o600 & !umask);
    assert_eq!(
        normalize_native(&std::fs::read_to_string(&file).unwrap()) + "\n",
        NATIVE_ENTRY.replace("ID", "id-par1")
    );
    check_index(&p(&d, "index1.log"), "id-par1", &file);

    // SecAuditLog and SecAuditLog2: index into SecAuditLog2; the other
    // is not opened.
    let rules = rules_with(|a| {
        a.log_type = Some(AuditLogType::Parallel);
        a.storage_dir = Some(storage.to_str().unwrap().into());
        a.log = Some(p(&d, "index1b.log"));
        a.log2 = Some(p(&d, "index2.log"));
    });
    run(&rules, "id-par2", |t| t.time_stamp = ts);
    let file = check_parallel_entry(&storage, "id-par2", ts, 0o640 & !umask);
    assert!(!d.join("index1b.log").exists());
    check_index(&p(&d, "index2.log"), "id-par2", &file);

    // SecAuditLog2 only.
    let rules = rules_with(|a| {
        a.log_type = Some(AuditLogType::Parallel);
        a.storage_dir = Some(storage.to_str().unwrap().into());
        a.log2 = Some(p(&d, "index2b.log"));
    });
    run(&rules, "id-par3", |t| t.time_stamp = ts);
    let file = check_parallel_entry(&storage, "id-par3", ts, 0o640 & !umask);
    check_index(&p(&d, "index2b.log"), "id-par3", &file);

    // JSON, no index; default directory mode.
    let storage_json = d.join("parjson");
    let rules = rules_with(|a| {
        a.log_type = Some(AuditLogType::Parallel);
        a.format = Some(AuditLogFormat::Json);
        a.storage_dir = Some(storage_json.to_str().unwrap().into());
    });
    run(&rules, "id-par4", |t| t.time_stamp = ts);
    let day = storage_json.join(crate::utils::system::strftime_local(ts, "%Y%m%d"));
    assert_eq!(std::fs::metadata(&day).unwrap().permissions().mode() & 0o777, 0o750 & !umask);
    let file = check_parallel_entry(&storage_json, "id-par4", ts, 0o640 & !umask);
    assert!(std::fs::read_to_string(file).unwrap().contains("\"unique_id\":\"id-par4\""));
}

/// The id of a transaction can come from the client (nginx:
/// `modsecurity_transaction_id "$http_x_request_id"`). Whatever it is,
/// the entry is written, in a file of its own in the directory of its
/// minute. (The id was put in the file name as it was: with a `/`, a
/// NUL or 250 bytes the entry could not be written, and was lost.)
#[test]
fn parallel_writer_with_any_transaction_id() {
    let d = temp_dir("parallel-ids");
    let storage = d.join("par");
    let rules = rules_with(|a| {
        a.log_type = Some(AuditLogType::Parallel);
        a.format = Some(AuditLogFormat::Json);
        a.storage_dir = Some(storage.to_str().unwrap().into());
    });
    let ts = crate::utils::system::now();
    let minute = storage
        .join(crate::utils::system::strftime_local(ts, "%Y%m%d"))
        .join(crate::utils::system::strftime_local(ts, "%Y%m%d-%H%M"));
    let long = "x".repeat(250);
    let ids = ["plain-id_1.2", "a/b", "../../../escaped", "a b", "", "tab\tquote\"", long.as_str(), "a_b", "a\0b"];
    for (n, id) in ids.iter().enumerate() {
        run(&rules, id, |t| t.time_stamp = ts);
        let files: Vec<_> = std::fs::read_dir(&minute).unwrap().map(|entry| entry.unwrap()).collect();
        assert_eq!(files.len(), n + 1, "{id:?}: a file of its own");
        assert!(files.iter().all(|entry| entry.file_type().unwrap().is_file()), "{id:?}");
    }
    // The id is in the entry as it is; the plain one is the file name.
    let second = crate::utils::system::strftime_local(ts, "%Y%m%d-%H%M%S");
    assert!(minute.join(format!("{second}-plain-id_1.2")).is_file());
    let entries: Vec<String> =
        std::fs::read_dir(&minute).unwrap().map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap()).collect();
    assert!(entries.iter().any(|entry| entry.contains(r#""unique_id":"../../../escaped""#)), "{entries:?}");
    // Nothing but the days in the storage directory, nothing beside it.
    assert_eq!(std::fs::read_dir(&storage).unwrap().count(), 1);
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
}

/// The time of the JSON entry: `time_stamp`, in UTC in ISO 8601,
/// whatever the local time zone (C++ writes local time with `%c`).
#[test]
fn json_entry_has_the_time_in_utc_iso8601() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.time_stamp = 1_700_000_000;
    let json = String::from_utf8(format::json(&t, Parts::A)).unwrap();
    assert!(json.contains("\"time_stamp\":\"2023-11-14T22:13:20Z\",\"server_id\":"), "{json}");
    assert!(!json.contains("\"time\":"), "{json}");
}

/// The JSON entry is valid UTF-8 whatever bytes the client and the
/// backend sent: a byte that is not of a UTF-8 character is written
/// `\xHH`, as the request headers have it. (The URI, the response
/// headers, the response body and the data of a rule message were
/// written as they were: a client could make the entry of its own
/// request one that a JSON parser refuses.)
#[test]
fn the_json_entry_is_valid_utf8() {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    let conf = "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
        SecRule ARGS:a \"@rx .\" \"id:1,phase:2,pass,log,msg:'m %{MATCHED_VAR}',logdata:'%{MATCHED_VAR}'\"";
    rules.load(conf).unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/p\xff?a=q\xfe", b"POST", b"1.1");
    t.add_request_header(b"Host", b"h\xfd");
    t.add_request_header(b"Content-Type", b"text/plain");
    t.process_request_headers();
    t.append_request_body(b"b\xfc");
    t.process_request_body();
    t.add_response_header(b"X-R\xfb", b"r\xfa");
    t.process_response_headers(200, "HTTP 1.1");
    t.append_response_body("caf\u{e9} \u{5e9} b".as_bytes());
    t.append_response_body(b"\xf9");
    t.append_response_body(b"\xf9");
    t.process_response_body();
    t.process_logging();
    let entry = format::json(&t, Parts::all());
    let entry = String::from_utf8(entry).unwrap_or_else(|e| panic!("{}", String::from_utf8_lossy(e.as_bytes())));
    modsecurity_body::json::value::parse_tree(entry.trim_end().as_bytes()).unwrap();
    // What is UTF-8 is written as it is.
    for part in
        [r#""uri":"/p\\xff?a=q\\xfe""#, "\"body\":\"caf\u{e9} \u{5e9} b\\\\xf9\\\\xf9\"", r#""X-R\\xfb":"r\\xfa""#]
    {
        assert!(entry.contains(part), "{part}: {entry}");
    }
}

/// A header that occurs more than once is one key of the JSON audit
/// log, where the first of them was: its values in the order they
/// came, joined by `, ` (RFC 9110, section 5.3), under the name as it
/// was first written; the values of `Set-Cookie`, which cannot be
/// combined, are an array. The values are hidden one by one. (Each
/// occurrence was a key of its own: an object with duplicate keys,
/// which most JSON parsers refuse or read as the last value only;
/// owasp-modsecurity/ModSecurity#2777, #3368, ModSecurity-nginx#230.)
#[test]
fn repeated_headers_are_one_key_of_the_json_entry() {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules.load("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,nolog,sanitiseRequestHeader:X-Token\"").unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"GET", b"1.1");
    for (name, value) in [
        ("Host", "example.com"),
        ("Accept", "text/html"),
        ("X-Token", "one"),
        ("accept", "text/plain"),
        ("Cookie", "a=1"),
        ("ACCEPT", "*/*"),
        ("X-Token", "three"),
    ] {
        t.add_request_header(name.as_bytes(), value.as_bytes());
    }
    t.process_request_headers();
    for (name, value) in [
        ("Server", "a"),
        ("Set-Cookie", "a=1; Path=/"),
        ("Content-Type", "text/html"),
        ("set-cookie", "b=2"),
        ("Server", "b"),
        ("Set-Cookie", "c=3"),
        ("Vary", "Accept"),
    ] {
        t.add_response_header(name.as_bytes(), value.as_bytes());
    }
    t.process_response_headers(200, "HTTP 1.1");
    let json = String::from_utf8(format::json(&t, Parts::B | Parts::F)).unwrap();
    let headers = |of: &str| {
        let after = &json[json.find(&format!("\"{of}\":{{")).unwrap()..];
        let start = after.find("\"headers\":").unwrap() + 10;
        after[start..start + after[start..].find('}').unwrap() + 1].to_string()
    };
    assert_eq!(
        headers("request"),
        r#"{"Host":"example.com","Accept":"text/html, text/plain, */*","X-Token":"***, *****","Cookie":"a=1"}"#
    );
    assert_eq!(
        headers("response"),
        r#"{"Server":"a, b","Set-Cookie":["a=1; Path=/","b=2","c=3"],"Content-Type":"text/html","Vary":"Accept"}"#
    );

    // The native format writes a line for each, as they came.
    let native = String::from_utf8(format::native(&t, Parts::B | Parts::F, "-z--", "")).unwrap();
    assert_eq!(native.to_lowercase().matches("accept: ").count(), 3, "{native}");
    assert_eq!(native.to_lowercase().matches("set-cookie: ").count(), 3, "{native}");
}
