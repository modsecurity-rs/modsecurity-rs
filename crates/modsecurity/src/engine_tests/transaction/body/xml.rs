//! XML bodies.

use crate::actions::RuleAction;
use crate::engine_tests::transaction::body::run;
use crate::instance::ModSecurity;
use crate::operators::operator::Operator;
use crate::rule::{Rule, RuleActions, RuleKind};
use crate::rules_set::properties::ParseXmlIntoArgs;
use crate::test_support::variable;
use crate::test_support::{log, rules as new_rules};
use crate::transaction::{BodyProcessor, Transaction};
use crate::variables::Selector;
use crate::variables::variable_value::VariableValue;

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/test-cases/data/");

fn xml<'a>(ms: &'a ModSecurity, rules: &'a crate::rules_set::Rules, body: &[u8]) -> Transaction<'a> {
    run(ms, rules, &[(b"Content-Type", b"text/xml")], body, Some(BodyProcessor::Xml))
}

fn xpath(t: &Transaction<'_>, expr: &str, ns: Option<(&str, &str)>) -> Vec<String> {
    let mut actions: Vec<RuleAction> = Vec::new();
    if let Some((scope, href)) = ns {
        actions.push(RuleAction::XmlNs { prefix: scope.to_string(), uri: href.to_string() });
    }
    let rule = Rule::new(RuleActions { actions, ..Default::default() }, "test.conf", 1, RuleKind::SecAction);
    let v = variable("XML", Selector::Key(expr.to_string()));
    let mut l: Vec<VariableValue> = Vec::new();
    v.evaluate(t, &rule, &mut l);
    l.iter()
        .map(|v| {
            assert_eq!(v.key(), format!("XML:{}", expr).as_bytes());
            String::from_utf8_lossy(v.value()).into_owned()
        })
        .collect()
}

#[test]
fn document_and_xpath() {
    let ms = ModSecurity::new();
    let rules = new_rules();
    let rules = rules.build();
    let t = xml(&ms, &rules, br#"<a xmlns:p="http://x/ns"><p:b>1</p:b><p:b>2</p:b><c>3</c></a>"#);
    assert_eq!(t.vars.reqbody_error.value(), b"0");
    assert_eq!(xpath(&t, "/a/p:b", Some(("p", "http://x/ns"))), ["1", "2"]);
    assert_eq!(xpath(&t, "/a/c", None), ["3"]);
    assert!(xpath(&t, "count(/a/c)", None).is_empty());
    assert!(xpath(&t, "/a/q:b", None).is_empty());
    let l = log(&rules);
    assert!(l.iter().any(|m| m == "XML: Parsing complete (well_formed 1)."));
    assert!(l.iter().any(|m| m == "Registered XML namespace href \"http://x/ns\" prefix \"p\""));
    assert!(l.iter().any(|m| m == "XML: Unable to evaluate xpath expression."));
    assert!(!l.iter().any(|m| m.starts_with("XML: SecParseXmlIntoArgs")));

    // XML (no element) is the whole tree, keyed by its empty name.
    let mut l = Vec::new();
    variable("XML", Selector::All).evaluate(&t, &crate::test_support::rule(), &mut l);
    assert_eq!(l[0].key(), b"");
    assert_eq!(l[0].value(), b"[XML document tree]");
}

/// A namespace whose name is not an `http://` URI is selected too.
#[test]
fn xpath_with_a_urn_namespace() {
    let ms = ModSecurity::new();
    let rules = new_rules();
    let rules = rules.build();
    let t = xml(&ms, &rules, br#"<a xmlns:p="urn:example:ns" xmlns:s="https://x/ns"><p:b>1</p:b><s:c>2</s:c></a>"#);
    assert_eq!(xpath(&t, "/a/p:b", Some(("p", "urn:example:ns"))), ["1"]);
    assert_eq!(xpath(&t, "/a/s:c", Some(("s", "https://x/ns"))), ["2"]);
}

#[test]
fn parse_into_args() {
    let body = br#"<a x="1"><b>t1</b><c><d>t2</d><d>&amp;</d></c>tail<e/></a>"#;
    for mode in [Some(ParseXmlIntoArgs::On), Some(ParseXmlIntoArgs::OnlyArgs)] {
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.parse_xml_into_args = mode;
        let rules = rules.build();
        let t = xml(&ms, &rules, body);
        let mut l = Vec::new();
        t.vars.args.resolve(&mut l);
        let mut a: Vec<(String, String)> = l
            .iter()
            .map(|v| (String::from_utf8_lossy(v.key()).into_owned(), String::from_utf8_lossy(v.value()).into_owned()))
            .collect();
        a.sort();
        assert_eq!(
            a,
            [
                ("xml.a".to_string(), "tail".to_string()),
                ("xml.a.@x".to_string(), "1".to_string()),
                ("xml.a.b".to_string(), "t1".to_string()),
                ("xml.a.c.d".to_string(), "&".to_string()),
                ("xml.a.c.d".to_string(), "t2".to_string()),
                ("xml.a.e".to_string(), "".to_string()),
            ]
        );
        assert_eq!(t.vars.reqbody_error.value(), b"0");
        // OnlyArgs: no document
        assert_eq!(t.body.xml.as_ref().unwrap().document().is_some(), mode == Some(ParseXmlIntoArgs::On));
    }

    // SecArgumentsLimit stops the SAX parser
    let ms = ModSecurity::new();
    let mut rules = new_rules();
    rules.properties.settings.parse_xml_into_args = Some(ParseXmlIntoArgs::On);
    rules.properties.settings.arguments_limit = Some(2);
    let rules = rules.build();
    let t = xml(&ms, &rules, b"<a><b>1</b><b>2</b><b>3</b><b>4</b></a>");
    assert_eq!(t.vars.args.len(), 2);
    assert_eq!(t.vars.reqbody_error_msg.value(), b"XML parsing error: XML: Failed to parse document for ARGS.");
}

fn validate(op: &Operator, t: &mut Transaction<'_>) -> bool {
    crate::operators::operator::test_support::eval_in(op, t, b"")
}

/// `@validateDTD file`, as the engine builds it for a rule of `x.conf`.
fn dtd_op(file: &str) -> Result<Operator, String> {
    crate::operators::operator::instantiate("validateDTD", file, "x.conf").unwrap()
}

/// `@validateSchema file`, as the engine builds it for a rule of
/// `x.conf`.
fn schema_op(file: &str) -> Result<Operator, String> {
    crate::operators::operator::instantiate("validateSchema", file, "x.conf").unwrap()
}

#[test]
fn validate_dtd_and_schema() {
    let envelope = br#"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE Envelope SYSTEM "SoapEnvelope.dtd">
<Envelope><Body><getInput><id type="string">12123</id></getInput></Body></Envelope>"#;
    let ms = ModSecurity::new();
    let mut rules = new_rules();
    rules.properties.settings.xml_external_entity = Some(true);
    let dtd_path = format!("{}SoapEnvelope.dtd", DATA);
    let dtd = dtd_op(&dtd_path).unwrap();
    let bad_dtd = dtd_op(&format!("{}SoapEnvelope-bad.dtd", DATA)).unwrap();
    let missing = dtd_op("missing.dtd");
    assert!(missing.unwrap_err().starts_with("XML: File not found: missing.dtd. Looking at:"));

    let rules = rules.build();
    let mut t = xml(&ms, &rules, envelope);
    assert!(!validate(&dtd, &mut t));
    assert!(validate(&bad_dtd, &mut t));
    let l = log(&rules);
    assert!(l.contains(&format!("XML: Successfully validated payload against DTD: {}", dtd_path)));
    assert!(l.iter().any(|m| m.starts_with("XML: Failed to load DTD: ")));

    let invalid = String::from_utf8_lossy(envelope).replace("Body>", "xBody>");
    let mut t = xml(&ms, &rules, invalid.as_bytes());
    assert!(validate(&dtd, &mut t));
    let l = log(&rules);
    assert!(l.contains(&"XML Error: No declaration for element xBody\n".to_string()), "{:?}", l);
    assert!(l.contains(&"XML: DTD validation failed.".to_string()));

    // Schema
    let soap = br#"<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><x/></soap:Body></soap:Envelope>"#;
    let xsd_path = format!("{}SoapEnvelope.xsd", DATA);
    let xsd = schema_op(&xsd_path).unwrap();
    let mut t = xml(&ms, &rules, soap);
    assert!(!validate(&xsd, &mut t), "{:?}", log(&rules));
    assert!(log(&rules).contains(&format!("XML: Successfully validated payload against Schema: {}", xsd_path)));
    let mut t = xml(&ms, &rules, String::from_utf8_lossy(soap).replace("Body>", "xBody>").as_bytes());
    assert!(validate(&xsd, &mut t));
    assert!(log(&rules).iter().any(|m| m.starts_with(
        "XML Error: Element '{http://schemas.xmlsoap.org/soap/envelope/}xBody': This element is not expected."
    )));

    let bad_xsd_path = format!("{}SoapEnvelope-bad.xsd", DATA);
    let bad_xsd = schema_op(&bad_xsd_path).unwrap();
    let mut t = xml(&ms, &rules, soap);
    assert!(validate(&bad_xsd, &mut t));
    assert!(log(&rules).contains(&format!(
        "XML: Failed to load Schema: {0}. XML Error: Failed to parse the XML resource '{0}'.\n",
        bad_xsd_path
    )));

    // not well formed / no document
    let mut t = xml(&ms, &rules, b"<a>");
    assert!(validate(&xsd, &mut t));
    assert!(validate(&dtd, &mut t));
    let l = log(&rules);
    assert!(l.contains(&"XML: Schema validation failed because content is not well formed.".to_string()));
    assert!(l.contains(&"XML: DTD validation failed because content is not well formed.".to_string()));
    let mut t = Transaction::new(&ms, &rules, None);
    assert!(validate(&xsd, &mut t));
    assert!(log(&rules).contains(&"XML document tree could not be found for schema validation.".to_string()));
}

/// A DTD or schema is parsed once, by the first evaluation that can
/// load it, and used by the next ones (the file is not read again);
/// with `SecXMLExternalEntity Off` it still cannot be loaded.
#[test]
fn dtd_and_schema_are_parsed_once() {
    let soap = br#"<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><x/></soap:Body></soap:Envelope>"#;
    let envelope = br#"<?xml version="1.0" encoding="utf-8"?>
<Envelope><Body><getInput><id type="string">12123</id></getInput></Body></Envelope>"#;
    let directory = std::env::temp_dir().join(format!("modsec-xml-cache-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let xsd_path = directory.join("SoapEnvelope.xsd");
    let dtd_path = directory.join("SoapEnvelope.dtd");
    std::fs::copy(format!("{}SoapEnvelope.xsd", DATA), &xsd_path).unwrap();
    std::fs::copy(format!("{}SoapEnvelope.dtd", DATA), &dtd_path).unwrap();
    let xsd = schema_op(xsd_path.to_str().unwrap()).unwrap();
    let dtd = dtd_op(dtd_path.to_str().unwrap()).unwrap();

    let ms = ModSecurity::new();
    let mut on = new_rules();
    on.properties.settings.xml_external_entity = Some(true);
    let mut off = new_rules();
    off.properties.settings.xml_external_entity = Some(false);

    let on = on.build();
    let mut t = xml(&ms, &on, soap);
    assert!(!validate(&xsd, &mut t), "{:?}", log(&on));
    let mut t = xml(&ms, &on, envelope);
    assert!(!validate(&dtd, &mut t), "{:?}", log(&on));

    // Off: nothing is loaded, the kept ones are not used.
    let off = off.build();
    let mut t = xml(&ms, &off, soap);
    assert!(validate(&xsd, &mut t));
    assert!(log(&off).iter().any(|m| m.starts_with("XML: Failed to load Schema: ")), "{:?}", log(&off));
    let mut t = xml(&ms, &off, envelope);
    assert!(validate(&dtd, &mut t));
    assert!(log(&off).iter().any(|m| m.starts_with("XML: Failed to load DTD: ")));

    // On again: the kept ones, even without the files.
    std::fs::remove_dir_all(&directory).unwrap();
    let mut t = xml(&ms, &on, soap);
    assert!(!validate(&xsd, &mut t), "{:?}", log(&on));
    let mut t = xml(&ms, &on, envelope);
    assert!(!validate(&dtd, &mut t), "{:?}", log(&on));
}
