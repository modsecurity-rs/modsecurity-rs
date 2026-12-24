//! Bodies given whole or as a file, their limits, and what a connector sets
//! and reads.

use crate::{ModSecurity, RulesBuilder, Transaction};

/// What a transaction made of a request body: the result of adding it
/// (`added`), the length kept, and the status of the intervention.
fn outcome(t: &mut Transaction<'_>, added: bool) -> (bool, usize, Option<u16>) {
    (added, t.request_body_length(), t.intervention().map(|it| it.status))
}

#[test]
fn a_body_from_a_file_is_a_body_appended_whole() {
    let dir = std::env::temp_dir().join(format!("modsec-body-file-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ms = ModSecurity::new();
    for config in [
        "",
        "SecRequestBodyLimit 1000\nSecRequestBodyLimitAction ProcessPartial",
        "SecRequestBodyLimit 1000\nSecRequestBodyLimitAction Reject",
    ] {
        let mut rules = RulesBuilder::new();
        rules.load(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{config}\n")).unwrap();
        let rules = rules.build();
        for size in [0, 999, 1000, 1001, 5000] {
            let body: Vec<u8> = (0..size).map(|i| b'a' + (i % 26) as u8).collect();
            let path = dir.join(format!("body-{size}"));
            std::fs::write(&path, &body).unwrap();

            let mut from_file = Transaction::new(&ms, &rules, None);
            let added = from_file.request_body_from_file(path.to_str().unwrap()).unwrap();
            let from_file = outcome(&mut from_file, added);
            let mut appended = Transaction::new(&ms, &rules, None);
            let added = appended.append_request_body(&body);
            assert_eq!(from_file, outcome(&mut appended, added), "{config:?}, {size} bytes");
        }
    }
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    assert!(t.request_body_from_file(dir.join("absent").to_str().unwrap()).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Past the limit the file is not read: an endless one is read up to
/// one byte more than the limit.
#[cfg(target_os = "linux")]
#[test]
fn a_body_from_a_file_is_read_up_to_the_limit() {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules.load("SecRequestBodyLimit 1000\nSecRequestBodyLimitAction ProcessPartial\n").unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    let added = t.request_body_from_file("/dev/zero").unwrap();
    assert_eq!(outcome(&mut t, added), (false, 1000, None));
}

/// Runs an exchange through rules with body limits of 5 bytes that
/// reject; the ids of the rules that matched, and whether the
/// transaction was interrupted.
fn run_body_limits(engine: &str, request_body: &[u8], response_body: &[u8]) -> (Vec<crate::rule::Id>, bool) {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(&format!(
            "SecRuleEngine {engine}\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
             SecRequestBodyLimit 5\nSecRequestBodyLimitAction Reject\n\
             SecResponseBodyLimit 5\nSecResponseBodyLimitAction Reject\n\
             SecRule REQUEST_BODY \"@streq abcde\" \"id:1,phase:2,pass,log\"\n\
             SecRule INBOUND_DATA_ERROR \"@eq 1\" \"id:2,phase:2,pass,log\"\n\
             SecRule RESPONSE_BODY \"@streq vwxyz\" \"id:3,phase:4,pass,log\"\n\
             SecRule OUTBOUND_DATA_ERROR \"@eq 1\" \"id:4,phase:4,pass,log\"\n"
        ))
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"POST", b"1.1");
    t.process_request_headers();
    assert!(t.append_request_body(request_body));
    let mut interrupted = t.intervention().is_some();
    t.process_request_body();
    t.process_response_headers(200, "HTTP 1.1");
    assert!(t.append_response_body(response_body));
    interrupted |= t.intervention().is_some();
    t.process_response_body();
    (t.rule_messages().iter().filter_map(|m| m.rule_id()).collect(), interrupted)
}

/// A value the connector sets (`set_tx_var`, nginx's
/// `modsecurity_tx_var`) is `TX:key` for the rules of every phase, as
/// if `setvar` had set it: under any case of its key, with the same
/// debug line.
#[test]
fn a_tx_var_from_the_connector() {
    use crate::engine_tests::support::{has_log, rules};
    let ms = ModSecurity::new();
    let mut rules = rules();
    rules
        .load(
            "SecRuleEngine On\n\
             SecRule TX:SSL_JA4 \"@streq t13d1516h2\" \"id:1,phase:1,pass,log\"\n\
             SecRule TX:ssl_ja4 \"@streq t13d1516h2\" \"id:2,phase:2,pass,log\"\n\
             SecRule &TX:tenant \"@eq 0\" \"id:3,phase:1,pass,log\"\n",
        )
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"GET", b"1.1");
    t.set_tx_var(b"ssl_ja4", b"t13d1516h2");
    t.process_request_headers();
    t.process_request_body();
    let ids: Vec<_> = t.rule_messages().iter().filter_map(|m| m.rule_id()).collect();
    assert_eq!(ids, [1, 3, 2]);
    assert!(has_log(&t, "Saving variable: TX:ssl_ja4 with value: t13d1516h2"));
}

/// `tx_var` reads what the rules (or the connector) set in `TX`, under
/// any case of its key (nginx's `$modsecurity_tx_<key>`).
#[test]
fn a_tx_var_for_the_connector() {
    let ms = ModSecurity::new();
    let mut rules = crate::engine_tests::support::rules();
    rules.load("SecRuleEngine On\nSecAction \"id:1,phase:1,pass,nolog,setvar:tx.Bot_Score=+3\"\n").unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"GET", b"1.1");
    assert_eq!(t.tx_var(b"bot_score"), None);
    t.set_tx_var(b"ssl_ja4", b"t13d1516h2");
    t.process_request_headers();
    assert_eq!(t.tx_var(b"bot_score"), Some(&b"3"[..]));
    assert_eq!(t.tx_var(b"BOT_SCORE"), Some(&b"3"[..]));
    assert_eq!(t.tx_var(b"ssl_ja4"), Some(&b"t13d1516h2"[..]));
}

/// Why the response body is not inspected, in words.
#[test]
fn response_body_disabled() {
    use crate::engine_tests::support::{has_log, rules};
    for (access, said) in
        [("SecResponseBodyAccess Off\n", "SecResponseBodyAccess Off"), ("", "no SecResponseBodyAccess")]
    {
        let ms = ModSecurity::new();
        let mut rules = rules();
        rules.load(&format!("SecRuleEngine On\n{access}")).unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_response_body();
        assert!(has_log(&t, &format!("Response body is disabled ({said}): not inspected")), "{said}");
    }
}

/// The rules that logged when a form is posted with `config`, the
/// status of the intervention, and the body the audit log writes.
fn run_without_bodies(config: &str) -> (Vec<crate::rule::Id>, Option<u16>, Vec<u8>) {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(&format!(
            "SecRuleEngine On\n{config}\n\
             SecRule ARGS_POST|REQUEST_BODY \"@contains secret\" \"id:1,phase:2,pass,log\"\n\
             SecRule ARGS_POST \"@contains secret\" \"id:2,phase:5,pass,log\"\n\
             SecRule RESPONSE_BODY \"@contains leak\" \"id:3,phase:4,pass,log\"\n\
             SecRule REQUEST_URI \"@contains evil\" \"id:4,phase:2,pass,log\"\n\
             SecRule RESPONSE_STATUS \"@eq 500\" \"id:5,phase:4,deny,status:403\"\n"
        ))
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/evil", b"POST", b"1.1");
    t.add_request_header(b"Content-Type", b"application/x-www-form-urlencoded");
    t.process_request_headers();
    t.append_request_body(b"a=secret");
    t.process_request_body();
    t.add_response_header(b"Content-Type", b"text/html");
    t.process_response_headers(500, "HTTP 1.1");
    t.append_response_body(b"leak");
    t.process_response_body();
    let status = t.intervention().map(|it| it.status);
    t.process_logging();
    let logged = t.logged_request_body().into_owned();
    (t.rule_messages().iter().filter_map(|m| m.rule_id()).collect(), status, logged)
}

/// Without access to a body the rules of its phase still run on the
/// rest of the transaction; the request body is not parsed (no
/// `ARGS_POST` in any phase) and the audit log does not write it.
#[test]
fn the_rules_of_a_body_phase_run_without_the_body() {
    let both = "SecRequestBodyAccess On\nSecResponseBodyAccess On";
    assert_eq!(run_without_bodies(both), (vec![1, 4, 3, 5, 2], Some(403), b"a=secret".to_vec()));
    for config in [
        "SecRequestBodyAccess Off\nSecResponseBodyAccess Off",
        // Response bodies are not inspected unless said so.
        "SecRequestBodyAccess Off",
        "SecRequestBodyAccess On\nSecAction \"id:9,phase:1,nolog,ctl:requestBodyAccess=Off\"",
    ] {
        assert_eq!(run_without_bodies(config), (vec![4, 5], Some(403), Vec::new()), "{config}");
    }
    // A response content type that is not inspected.
    let listed = format!("{both}\nSecResponseBodyMimeType application/json");
    assert_eq!(run_without_bodies(&listed), (vec![1, 4, 5, 2], Some(403), b"a=secret".to_vec()));
}

/// With `Reject` and an engine that only detects, the rules see the
/// body up to the limit: what `On` would have rejected.
#[test]
fn detection_only_sees_the_body_up_to_the_limit() {
    assert_eq!(run_body_limits("DetectionOnly", b"abcdefghij", b"vwxyz0123"), (vec![1, 2, 3, 4], false));
    assert_eq!(run_body_limits("On", b"abcdefghij", b"vwxyz0123"), (vec![2, 4], true));
    assert_eq!(run_body_limits("DetectionOnly", b"abcde", b"vwxyz"), (vec![1, 3], false));
}

/// An id is a part of file names as it is only when it is plain; any
/// other gives a name of its own, in which nothing is a path. An upload
/// of a transaction with such an id is saved. (The id was put in the
/// name as it was: with a `/` the file could not be created.)
#[test]
fn an_id_in_a_file_name() {
    let ms = ModSecurity::new();
    let dir = std::env::temp_dir().join(format!("msrs-id-in-file-name-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut rules = RulesBuilder::new();
    let conf = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecUploadDir {}\nSecTmpSaveUploadedFiles On\nSecUploadKeepFiles On\n",
        dir.display()
    );
    rules.load(&conf).unwrap();
    let rules = rules.build();
    let name = |id: &str| Transaction::with_id(&ms, &rules, id, None).id_in_file_name().into_owned();
    assert_eq!(name("plain-id_1.2"), "plain-id_1.2");
    let long = "x".repeat(97);
    let ids = ["a/b", "a_b", "a b", "a\0b", "", "../..", "..", long.as_str()];
    let names: Vec<String> = ids.iter().map(|id| name(id)).collect();
    assert_eq!(&names[0][..4], "a_b-");
    assert_eq!(names[1], "a_b");
    assert_eq!(names[5].len(), "_____-".len() + 16);
    assert_eq!(names[6], "..");
    assert_eq!(names[7].len(), 96 + 1 + 16);
    for (n, name) in names.iter().enumerate() {
        assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)), "{name}");
        assert!(!names[..n].contains(name), "{name}");
    }

    let mut t = Transaction::with_id(&ms, &rules, "a/../b", None);
    t.process_uri(b"/", b"POST", b"1.1");
    t.add_request_header(b"Content-Type", b"multipart/form-data; boundary=0000");
    t.process_request_headers();
    t.append_request_body(
        b"--0000\r\nContent-Disposition: form-data; name=\"f\"; filename=\"f.txt\"\r\n\r\ncontent\r\n--0000--\r\n",
    );
    t.process_request_body();
    t.process_logging();
    drop(t);
    let saved: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(saved.len(), 1, "{saved:?}");
    assert!(saved[0].to_string_lossy().contains("-a_.._b-"), "{saved:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}
