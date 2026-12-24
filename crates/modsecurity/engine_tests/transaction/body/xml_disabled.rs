/// Without the `libxml2` feature an XML body is an error, also an empty
/// one, and the operators that validate a document match.
#[test]
fn an_xml_body_without_libxml2() {
    use super::run;
    use crate::engine_tests::support::rules as new_rules;
    use crate::transaction::BodyProcessor;

    let mut rules = new_rules();
    rules
        .load(
            "SecRuleEngine On\nSecRequestBodyAccess On\n\
             SecRule XML \"@validateDTD x.dtd\" \"id:1,phase:2,pass,setvar:tx.dtd=1\"\n\
             SecRule XML \"@validateSchema x.xsd\" \"id:2,phase:2,pass,setvar:tx.schema=1\"\n\
             SecRule XML:/a \"@rx .\" \"id:3,phase:2,pass,setvar:tx.xpath=1\"\n",
        )
        .unwrap();
    let rules = rules.build();
    let ms = crate::ModSecurity::new();
    for body in [&b"<a>b</a>"[..], b""] {
        let t = run(&ms, &rules, &[(b"Content-Type", b"text/xml")], body, Some(BodyProcessor::Xml));
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert_eq!(t.vars.reqbody_error_msg.value(), b"XML parsing error: XML support was not enabled");
        let matched = [&b"dtd"[..], b"schema", b"xpath"].map(|key| t.tx_var(key).is_some());
        assert_eq!(matched, [true, true, false]);
    }
}
