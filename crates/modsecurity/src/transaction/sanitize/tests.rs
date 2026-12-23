use super::*;
use crate::instance::ModSecurity;
use crate::test_support::rules as new_rules;

/// A multipart value that is not where the parser says is hidden
/// wherever it is in the body.
#[test]
fn a_multipart_value_not_at_its_place_is_hidden_where_it_is() {
    let ms = ModSecurity::new();
    let mut rules = new_rules();
    rules.load("SecRequestBodyAccess On\nSecAction \"id:1,phase:1,pass,nolog,sanitizeArg:a\"").unwrap();
    let body = b"--0000\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n--0000--\r\n";
    let rules = rules.build();
    let mut t = Transaction::with_id(&ms, &rules, "ID", None);
    t.process_uri(b"/", b"POST", b"1.1");
    t.add_request_header(b"Content-Type", b"multipart/form-data; boundary=0000");
    t.process_request_headers();
    t.append_request_body(body);
    t.process_request_body();
    assert_eq!(t.logged_request_body().as_ref(), &body.replace_value());
    // As if the parser had reported another place.
    let Some(ParsedBody::Multipart { base }) = t.body.parsed else { panic!("{:?}", t.body.parsed) };
    t.body.parsed = Some(ParsedBody::Multipart { base: base + 3 });
    assert_eq!(t.logged_request_body().as_ref(), &body.replace_value());

    trait ReplaceValue {
        fn replace_value(&self) -> Vec<u8>;
    }
    impl ReplaceValue for [u8] {
        fn replace_value(&self) -> Vec<u8> {
            String::from_utf8_lossy(self).replace("\r\nvalue\r\n", "\r\n*****\r\n").into_bytes()
        }
    }
}

/// The cookies the audit log finds in a `Cookie` header are the ones the
/// engine reads (`REQUEST_COOKIES`), with their values where they are.
#[test]
fn cookies_as_the_engine_reads_them() {
    let pieces = ["", " ", "a=1", " b=2 ", "=3", "c", "d=", "e==4", "\tf=5\t", "a=6"];
    let ms = ModSecurity::new();
    let rules = crate::rules_set::RulesBuilder::new().build();
    let mut checked = 0;
    for &x in &pieces {
        for &y in &pieces {
            for &z in &pieces {
                for header in [format!("{x};{y};{z}"), format!("{x};{y}"), format!("{x}; {y};"), x.to_string()] {
                    let mut t = Transaction::new(&ms, &rules, None);
                    t.add_request_header(b"Cookie", header.as_bytes());
                    let mut l = Vec::new();
                    t.vars.request_cookies.resolve(&mut l);
                    let mut engine: Vec<(Vec<u8>, Vec<u8>)> =
                        l.iter().map(|v| (v.key().to_vec(), v.value().to_vec())).collect();
                    // The audit log has the header as `REQUEST_HEADERS`
                    // has it: without the blanks around its value.
                    let h = t.vars.request_headers.resolve_first(b"Cookie").unwrap();
                    let mut found: Vec<(Vec<u8>, Vec<u8>)> =
                        cookies(&h).map(|(n, v)| (h[n].to_vec(), h[v].to_vec())).collect();
                    engine.sort();
                    found.sort();
                    assert_eq!(found, engine, "{header:?}");
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 4000);
}

/// The arguments the audit log finds in a form are the ones the engine
/// reads (`ARGS`): hiding one of them hides the bytes of its values as
/// written, and nothing else.
#[test]
fn forms_as_the_engine_reads_them() {
    let pieces = ["", "a=1", "a", "=2", "%61=3", "b=%zz", "a=x=y", "+a=4", "c=%2526", "A=5"];
    let ms = ModSecurity::new();
    let rules = crate::rules_set::RulesBuilder::new().build();
    let mut checked = 0;
    for &x in &pieces {
        for &y in &pieces {
            for &z in &pieces {
                let form = format!("{x}&{y}&{z}");
                let mut t = Transaction::new(&ms, &rules, None);
                t.extract_arguments(crate::transaction::arguments::ArgumentOrigin::Get, form.as_bytes(), 0);
                let mut l = Vec::new();
                t.vars.args.resolve(&mut l);
                for v in &l {
                    let mut sanitize = Sanitize::default();
                    sanitize.hide(Place::Argument, v.key(), Extent::Whole);
                    let mut logged = form.clone().into_bytes();
                    sanitize.apply_to_form(&mut logged, b'&');
                    // The values as written of the pairs with that name.
                    let mut expected = String::new();
                    for (i, pair) in form.split('&').enumerate() {
                        if i > 0 {
                            expected.push('&');
                        }
                        match pair.split_once('=') {
                            Some((n, value))
                                if {
                                    let mut n = n.as_bytes().to_vec();
                                    decode_form(&mut n);
                                    n.eq_ignore_ascii_case(v.key())
                                } =>
                            {
                                expected.push_str(&format!("{n}={}", "*".repeat(value.len())))
                            }
                            _ => expected.push_str(pair),
                        }
                    }
                    assert_eq!(String::from_utf8(logged).unwrap(), expected, "{form:?} {v:?}");
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 1000, "{checked}");
}

/// How much of a value an extent hides.
#[test]
fn extents() {
    let hidden = |extents: &[Extent], value: &str| {
        let mut s = Sanitize::default();
        for e in extents {
            s.hide(Place::Argument, b"a", e.clone());
        }
        let mut v = value.as_bytes().to_vec();
        s.apply(Place::Argument, b"A", &mut v);
        String::from_utf8(v).unwrap()
    };
    let bytes = |b: &str, keep_start, keep_end| Extent::Bytes { bytes: b.as_bytes().to_vec(), keep_start, keep_end };
    assert_eq!(hidden(&[Extent::Whole], "value"), "*****");
    assert_eq!(hidden(&[], "value"), "value");
    assert_eq!(hidden(&[Extent::Whole], ""), "");
    assert_eq!(hidden(&[bytes("123", 0, 0)], "a123b123"), "a***b***");
    assert_eq!(hidden(&[bytes("12345", 1, 2)], "x12345"), "x1**45");
    // What is kept can be all of it.
    assert_eq!(hidden(&[bytes("12", 1, 1)], "x12"), "x12");
    assert_eq!(hidden(&[bytes("123", 5, 5)], "123"), "123");
    // Not there: all of the value.
    assert_eq!(hidden(&[bytes("zz", 0, 0)], "value"), "*****");
    assert_eq!(hidden(&[bytes("", 0, 0)], "value"), "*****");
    // Two of them, found in the value before either is hidden.
    assert_eq!(hidden(&[bytes("abc", 0, 0), bytes("bcd", 0, 0)], "xabcdx"), "x****x");
    // `Whole` wins.
    assert_eq!(hidden(&[bytes("a", 0, 0), Extent::Whole], "abc"), "***");
}

/// The actions are read with their values: a name for the named ones,
/// nothing for `sanitizeMatched`, nothing or `start/end` for
/// `sanitizeMatchedBytes`; both spellings, in any case.
#[test]
fn parsing() {
    let loads = |actions: &str| {
        let mut rules = crate::rules_set::RulesBuilder::new();
        rules
            .load(&format!("SecAction \"id:1,phase:1,pass,{actions}\""))
            .map(|_| ())
            .map_err(|e| e.message().to_string())
    };
    for prefix in ["sanitise", "sanitize", "SANITIZE"] {
        for a in [
            "Arg:a",
            "Arg:'a b'",
            "RequestHeader:h",
            "ResponseHeader:h",
            "Matched",
            "MatchedBytes",
            "MatchedBytes:1/4",
            "MatchedBytes:'10/0'",
        ] {
            assert_eq!(loads(&format!("{prefix}{a}")), Ok(()), "{prefix}{a}");
        }
        for a in
            ["Arg", "Arg:", "Matched:x", "MatchedBytes:1", "MatchedBytes:a/b", "MatchedBytes:1/", "MatchedBytes:-1/2"]
        {
            let error = loads(&format!("{prefix}{a}")).unwrap_err();
            assert!(error.contains(&format!("Expecting an action, got: {prefix}{a}")), "{prefix}{a}: {error}");
        }
    }
}
