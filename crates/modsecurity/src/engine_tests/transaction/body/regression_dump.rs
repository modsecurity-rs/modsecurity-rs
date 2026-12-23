//! Differential harness: runs the requests of regression test files through
//! the request body processors and prints the related debug log messages,
//! for comparison with the C++ implementation. Run with
//! `BODYPROC_REGRESSION=<file.json>[,...] cargo test --lib regression_dump -- --ignored --nocapture`.

use crate::instance::ModSecurity;
use crate::rules_set::RulesBuilder;
use crate::rules_set::properties::{ParseXmlIntoArgs, parse_config_number, parse_octal_mode};
use crate::test_support::{log, rules as new_rules};
use crate::transaction::{BodyProcessor, Transaction};
use modsecurity_body::json::value::{JsonValue, parse_tree};

const PREFIXES: &[&str] = &[
    "Multipart",
    "Adding request argument",
    "Skipping request argument",
    "XML",
    "JSON",
    "Request body excluding files",
    "Registered XML",
    "Failed to register",
];

fn s(v: Option<&JsonValue>) -> Vec<u8> {
    match v {
        Some(JsonValue::String(s)) => s.clone(),
        Some(JsonValue::Number(n)) => n.clone(),
        _ => Vec::new(),
    }
}

fn configure(rules: &mut RulesBuilder, lines: &[String]) -> (Option<BodyProcessor>, Option<ParseXmlIntoArgs>) {
    let p = &mut rules.properties;
    let mut processor = None;
    let mut ctl_args = None;
    for l in lines {
        let mut it = l.splitn(2, ' ');
        let d = it.next().unwrap_or("").to_ascii_lowercase();
        let v = it.next().unwrap_or("").trim().trim_matches('"').to_string();
        let b = |v: &str| {
            if v.eq_ignore_ascii_case("on") { Some(true) } else { Some(false) }
        };
        match d.as_str() {
            "secrequestbodyjsondepthlimit" => {
                p.settings.request_body_json_depth_limit = Some(parse_config_number(&v).unwrap())
            }
            "secargumentslimit" => p.settings.arguments_limit = Some(parse_config_number(&v).unwrap()),
            "secrequestbodynofileslimit" => {
                p.settings.request_body_no_files_limit = Some(parse_config_number(&v).unwrap())
            }
            "secrequestbodylimit" => p.settings.request_body_limit = Some(parse_config_number(&v).unwrap()),
            "secuploadfilelimit" => p.settings.upload_file_limit = Some(parse_config_number(&v).unwrap()),
            "secuploadfilemode" => p.settings.upload_file_mode = Some(parse_octal_mode(&v).unwrap()),
            "secuploaddir" => p.settings.upload_directory = Some(v.clone()),
            "secuploadkeepfiles" => p.settings.upload_keep_files = b(&v),
            "sectmpsaveuploadedfiles" => p.settings.tmp_save_uploaded_files = b(&v),
            "secxmlexternalentity" => p.settings.xml_external_entity = b(&v),
            "secparsexmlintoargs" => {
                p.settings.parse_xml_into_args = match v.to_ascii_lowercase().as_str() {
                    "on" => Some(ParseXmlIntoArgs::On),
                    "onlyargs" => Some(ParseXmlIntoArgs::OnlyArgs),
                    _ => Some(ParseXmlIntoArgs::Off),
                }
            }
            "secrule" => {
                if l.contains("ctl:requestBodyProcessor=XML") {
                    processor = Some(BodyProcessor::Xml);
                } else if l.contains("ctl:requestBodyProcessor=JSON") {
                    processor = Some(BodyProcessor::Json);
                }
                if l.contains("ctl:parseXmlIntoArgs=OnlyArgs") {
                    ctl_args = Some(ParseXmlIntoArgs::OnlyArgs);
                } else if l.contains("ctl:parseXmlIntoArgs=On") {
                    ctl_args = Some(ParseXmlIntoArgs::On);
                } else if l.contains("ctl:parseXmlIntoArgs=Off") {
                    ctl_args = Some(ParseXmlIntoArgs::Off);
                }
            }
            _ => {}
        }
    }
    (processor, ctl_args)
}

/// Emulates the `SecRule XML...` rules of a test: XPath targets (with
/// the rule's `xmlns` actions) and the validation operators.
fn xml_rules(t: &mut Transaction<'_>, lines: &[String]) {
    use crate::actions::xmlns::XmlNs;
    use crate::operators::operator::Operator;

    for l in lines {
        let Some(rest) = l.strip_prefix("SecRule XML") else {
            continue;
        };
        let target = format!("XML{}", rest.split(' ').next().unwrap_or(""));
        let quoted: Vec<&str> = l.split('"').collect();
        let op = quoted.get(1).copied().unwrap_or("");
        let actions = quoted.get(3).copied().unwrap_or("");
        let mut acts: Vec<crate::actions::rule_action::RuleAction> = Vec::new();
        for a in actions.split(',') {
            if let Some(payload) = a.strip_prefix("xmlns:") {
                let (prefix, uri) = payload.split_once('=').unwrap();
                let x = XmlNs { prefix: prefix.to_string(), uri: uri.trim_matches('\'').to_string() };
                acts.push(crate::actions::rule_action::RuleAction::from(x));
            }
        }
        let rule = crate::test_support::rule(acts);
        if target != "XML" {
            let v = crate::test_support::variable(
                "XML",
                crate::variables::Selector::Key(target.strip_prefix("XML:").unwrap_or(&target).to_string()),
            );
            let mut values = Vec::new();
            v.evaluate(t, Some(&rule), &mut values);
            for x in values {
                println!("XMLVAR {}={}", String::from_utf8_lossy(x.key()), String::from_utf8_lossy(x.value()));
            }
        }
        let (name, param) = op.split_once(' ').unwrap_or((op, ""));
        let o: Operator = match name {
            "@validateDTD" | "@validateSchema" => {
                crate::operators::operator::instantiate(&name[1..], param, "x.json").unwrap().unwrap()
            }
            _ => continue,
        };
        let mut rm = crate::rule::message::RuleMessage::new(&rule);
        println!(
            "OP {} -> {}",
            name,
            o.evaluate(&mut crate::operators::operator::MatchContext::new(t, &rule, &mut rm), b"")
        );
    }
}

#[test]
#[ignore]
fn regression_dump() {
    let Ok(files) = std::env::var("BODYPROC_REGRESSION") else {
        return;
    };
    // resources are relative to the test directory
    if let Ok(dir) = std::env::var("BODYPROC_CWD") {
        std::env::set_current_dir(dir).unwrap();
    }
    for f in files.split(',') {
        let data = std::fs::read(f).unwrap();
        let JsonValue::Array(tests) = parse_tree(&data).unwrap() else { panic!("not an array") };
        for (i, test) in tests.iter().enumerate() {
            println!("=== {} {}", i, String::from_utf8_lossy(&s(test.get("title"))));
            let lines: Vec<String> = match test.get("rules") {
                Some(JsonValue::Array(a)) => {
                    a.iter().map(|r| String::from_utf8_lossy(&s(Some(r))).into_owned()).collect()
                }
                _ => Vec::new(),
            };
            let mut rules = new_rules();
            let (processor, ctl_args) = configure(&mut rules, &lines);
            let ms = ModSecurity::new();
            let rules = rules.build();
            {
                let req = test.get("request").unwrap();
                let mut t = Transaction::new(&ms, &rules, None);
                t.process_connection("200.249.12.31", 123, "200.249.12.31", 80);
                t.process_uri(&s(req.get("uri")), &s(req.get("method")), b"1.1");
                if let Some(JsonValue::Object(h)) = req.get("headers") {
                    for (k, v) in h {
                        t.add_request_header(k, &s(Some(v)));
                    }
                }
                t.process_request_headers();
                if let Some(p) = processor {
                    t.body.chosen = Some(p);
                }
                if let Some(a) = ctl_args {
                    t.ctl.parse_xml_into_args = Some(a);
                }
                let mut body = Vec::new();
                if let Some(JsonValue::Array(b)) = req.get("body") {
                    for l in b {
                        body.extend_from_slice(&s(Some(l)));
                    }
                }
                t.append_request_body(&body);
                t.process_request_body();
                xml_rules(&mut t, &lines);
                let mut vars = Vec::new();
                t.vars.args.resolve(&mut vars);
                for v in vars.iter().rev() {
                    println!("ARG {}={}", String::from_utf8_lossy(v.key()), String::from_utf8_lossy(v.value()));
                }
                println!("REQBODY_ERROR_MSG {}", String::from_utf8_lossy(t.vars.reqbody_error_msg.value()));
            }
            for m in log(&rules) {
                if PREFIXES.iter().any(|p| m.starts_with(p)) {
                    println!("{}", m);
                }
            }
        }
    }
}
