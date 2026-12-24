//! The request line, the headers and the cookies.

use crate::{ModSecurity, RulesBuilder, Transaction};

/// The rules that matched a request from 1.2.3.4, and the status it was
/// denied with, under `SecRuleEngine <engine>`: rule 1 is a rule of
/// phase 0 with `actions`, and rule 2 denies in phase 1.
fn run_phase_0(engine: &str, actions: &str) -> (Vec<crate::rule::Id>, Option<u16>) {
    let ms = ModSecurity::new();
    let mut rules = RulesBuilder::new();
    rules
        .load(&format!(
            "SecRuleEngine {engine}\n\
             SecRule REMOTE_ADDR \"@ipMatch 1.2.3.4\" \"id:1,phase:0,log,{actions}\"\n\
             SecRule REQUEST_METHOD \"@streq GET\" \"id:2,phase:1,log,deny,status:403\"\n"
        ))
        .unwrap();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
    assert_eq!(t.vars.remote_addr.value(), b"1.2.3.4", "{engine}");
    // As a connector does: a denied connection goes no further.
    let mut denied = t.intervention();
    if denied.is_none() {
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        denied = t.intervention();
    }
    (t.rule_messages().iter().filter_map(|m| m.rule_id()).collect(), denied.map(|it| it.status))
}

/// With the engine off no rule runs, the ones of phase 0 included: in
/// C++ rule 1 was logged, and could turn the engine on.
#[test]
fn the_engine_off_skips_phase_0() {
    for actions in ["deny,status:401", "pass,ctl:ruleEngine=On"] {
        assert_eq!(run_phase_0("Off", actions), (vec![], None), "{actions}");
    }
    assert_eq!(run_phase_0("On", "deny,status:401"), (vec![1], Some(401)));
    assert_eq!(run_phase_0("DetectionOnly", "deny,status:401"), (vec![1, 2], None));
    // A rule of phase 0 can still turn the engine off, or fully on.
    assert_eq!(run_phase_0("On", "pass,ctl:ruleEngine=Off"), (vec![1], None));
    assert_eq!(run_phase_0("DetectionOnly", "pass,ctl:ruleEngine=On"), (vec![1, 2], Some(403)));
}

/// The cookies of a `Cookie` header as `REQUEST_COOKIES` and
/// `REQUEST_COOKIES_NAMES` have them: (name, value, where the name is,
/// where the value is), counted from the start of the header's value
/// as it is given (with the blanks before it).
fn cookies(header: &str) -> Vec<(String, String, usize, usize)> {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new().build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.add_request_header(b"Cookie", header.as_bytes());
    let (mut names, mut values) = (Vec::new(), Vec::new());
    t.vars.request_cookies_names.resolve(&mut names);
    t.vars.request_cookies.resolve(&mut values);
    // The header is the first thing of the request.
    let base = "Cookie: ".len();
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    names
        .iter()
        .zip(&values)
        .map(|(n, v)| {
            let (at_name, at_value) = (n.origin()[0].offset - base, v.origin()[0].offset - base);
            assert!(header.as_bytes()[at_name..].starts_with(n.value()), "{header:?}");
            assert!(header.as_bytes()[at_value..].starts_with(v.value()), "{header:?}");
            (text(v.key()), text(v.value()), at_name, at_value)
        })
        .collect()
}

/// The request line is at offset 0 also when it is given after a
/// header, or again. Before, some of its variables were placed after
/// what the transaction had, and others (`QUERY_STRING`, `REQUEST_URI`)
/// at the start.
#[test]
fn the_request_line_is_at_the_start() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new().build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.add_request_header(b"Host", b"example.com");
    for _ in 0..2 {
        t.process_uri(b"/a/b?c=d", b"GET", b"1.1");
        let v = &t.vars;
        assert_eq!((v.request_method.offset(), v.request_line.offset()), (0, 0));
        assert_eq!((v.request_uri.offset(), v.request_uri_raw.offset()), (4, 4));
        assert_eq!((v.path_info.offset(), v.request_filename.offset()), (4, 4));
        assert_eq!((v.request_basename.offset(), v.query_string.offset()), (7, 9));
        assert_eq!(v.request_protocol.offset(), 13);
    }
}

/// The variables of the URI, each with its value and its origin (the
/// place and the length of what it was read from).
fn uri_variables(method: &str, uri: &str) -> Vec<(&'static str, String, usize, usize)> {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new().build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(uri.as_bytes(), method.as_bytes(), b"1.1");
    let v = &t.vars;
    [
        ("uri", &v.request_uri),
        ("raw", &v.request_uri_raw),
        ("filename", &v.request_filename),
        ("path_info", &v.path_info),
        ("basename", &v.request_basename),
        ("query", &v.query_string),
    ]
    .into_iter()
    .map(|(name, variable)| {
        let mut values = Vec::new();
        variable.evaluate_into(&mut values);
        let origin = values[0].origin().first().copied().unwrap_or_default();
        (name, String::from_utf8(variable.value().to_vec()).unwrap(), origin.offset, origin.length)
    })
    .collect()
}

/// The rules get the origin form of the target, decoded, at its place
/// in the request line; `REQUEST_URI_RAW` is the target as sent, and
/// `REQUEST_LINE` has it too.
#[test]
fn the_uri_variables_are_of_the_origin_form() {
    let s = |v: &str| v.to_string();
    assert_eq!(
        uri_variables("GET", "http://www.example.org/%61dmin/users?x=1#f"),
        [
            ("uri", s("/admin/users?x=1"), 26, 18),
            ("raw", s("http://www.example.org/%61dmin/users?x=1#f"), 4, 42),
            ("filename", s("/admin/users"), 26, 14),
            ("path_info", s("/admin/users"), 26, 14),
            ("basename", s("users"), 33, 5),
            ("query", s("x=1"), 41, 3),
        ]
    );
    // A path that was not sent has its place and no length.
    assert_eq!(
        uri_variables("OPTIONS", "http://h?x=/a"),
        [
            ("uri", s("*?x=/a"), 16, 5),
            ("raw", s("http://h?x=/a"), 8, 13),
            ("filename", s("*"), 16, 0),
            ("path_info", s("*"), 16, 0),
            ("basename", s(""), 0, 0),
            ("query", s("x=/a"), 17, 4),
        ]
    );
    assert_eq!(
        uri_variables("GET", "http://h"),
        [
            ("uri", s("/"), 12, 0),
            ("raw", s("http://h"), 4, 8),
            ("filename", s("/"), 12, 0),
            ("path_info", s("/"), 12, 0),
            ("basename", s(""), 0, 0),
            ("query", s(""), 0, 0),
        ]
    );
    // Nothing stands for the path of a target that is only a query.
    assert_eq!(
        uri_variables("GET", "http:?a=b"),
        [
            ("uri", s("?a=b"), 9, 4),
            ("raw", s("http:?a=b"), 4, 9),
            ("filename", s(""), 9, 0),
            ("path_info", s(""), 9, 0),
            ("basename", s(""), 0, 0),
            ("query", s("a=b"), 10, 3),
        ]
    );
    // The path is found before it is decoded.
    let encoded = uri_variables("GET", "http://h/%2F%2Fevil/a%3Fb?c");
    assert_eq!(encoded[0], ("uri", s("///evil/a?b?c"), 12, 19));
    assert_eq!(encoded[2], ("filename", s("///evil/a?b"), 12, 17));
    assert_eq!(encoded[5], ("query", s("c"), 30, 1));
}

/// `FULL_REQUEST` is the request line, an empty line, the headers, an
/// empty line and the body, and `FULL_REQUEST_LENGTH` its length.
/// Before, it started with the headers (and had two empty lines after
/// them), so a rule on it did not see the URI, and it was empty
/// without access to the request body.
#[test]
fn full_request_starts_with_the_request_line() {
    let ms = ModSecurity::new();
    for (access, body) in [("On", "b=1"), ("Off", "")] {
        let mut rules = RulesBuilder::new();
        rules.load(&format!("SecRuleEngine On\nSecRequestBodyAccess {access}\n")).unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/index.php?a=1#f", b"POST", b"1.1");
        t.add_request_header(b"Host", b"localhost");
        t.add_request_header(b"Content-Type", b"\tapplication/x-www-form-urlencoded");
        t.process_request_headers();
        // It is the request of phase 2.
        assert_eq!(t.vars.full_request.value(), b"", "{access}");
        t.append_request_body(b"b=1");
        t.process_request_body();
        let expected = format!(
            "POST /index.php?a=1#f HTTP/1.1\n\n\
             Host: localhost\n\
             Content-Type: application/x-www-form-urlencoded\n\n\
             {body}"
        );
        assert_eq!(String::from_utf8_lossy(t.vars.full_request.value()), expected, "{access}");
        assert_eq!(t.vars.full_request_length.value(), expected.len().to_string().as_bytes(), "{access}");
    }

    // Without headers and without a body.
    let rules = RulesBuilder::new().build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_uri(b"/", b"GET", b"1.1");
    t.process_request_headers();
    t.process_request_body();
    assert_eq!(t.vars.full_request.value(), b"GET / HTTP/1.1\n\n\n");
    assert_eq!(t.vars.full_request_length.value(), b"17");
}

/// The request headers named `name`, as `REQUEST_HEADERS` has them:
/// (value, where it is in the request).
fn headers(t: &Transaction<'_>, name: &str) -> Vec<(String, usize)> {
    let mut found = Vec::new();
    t.vars.request_headers.resolve_key(name.as_bytes(), &mut found);
    found.iter().map(|h| (String::from_utf8(h.value().to_vec()).unwrap(), h.origin()[0].offset)).collect()
}

/// The value of a header is without the spaces and tabs around it, and
/// so is what is read from it. Before, the value was as the connector
/// gave it: a tab before `application/x-www-form-urlencoded` left the
/// body without a processor.
#[test]
fn a_header_value_is_without_the_blanks_around_it() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new().build();
    let mut t = Transaction::new(&ms, &rules, None);
    // The request so far: `X-A: ` is at 0, its value of 9 bytes at 5,
    // and the next header starts after the line feed.
    t.add_request_header(b"X-A", b"\t value \t");
    t.add_request_header(b"X-B", b"a \t b");
    assert_eq!(headers(&t, "X-A"), [("value".to_string(), 7)]);
    assert_eq!(headers(&t, "X-B"), [("a \t b".to_string(), 20)]);

    // Blanks only: an empty value. Other white space is part of it.
    t.add_request_header(b"X-C", b" \t ");
    t.add_request_header(b"X-D", b"\x0b\x0c x\r\n");
    assert_eq!(headers(&t, "X-C")[0].0, "");
    assert_eq!(headers(&t, "X-D")[0].0, "\x0b\x0c x\r\n");

    // What is read from a header.
    t.add_request_header(b"Authorization", b" \tBasic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\t");
    t.add_request_header(b"Content-Type", b"\tapplication/x-www-form-urlencoded ");
    t.add_request_header(b"Cookie", b" a=1; b=2 \t");
    t.add_request_header(b"Host", b"\texample.com:8080 ");
    assert_eq!(t.vars.auth_type.value(), b"Basic");
    assert_eq!(crate::variables::computed::remote_user_name(&t), b"Aladdin");
    assert_eq!(t.vars.reqbody_processor.value(), b"URLENCODED");
    assert_eq!(t.vars.request_cookies.resolve_first(b"b").as_deref(), Some(&b"2"[..]));
    assert_eq!(t.vars.server_name.value(), b"example.com");
}

/// A server that serves the host of the request line says so.
#[test]
fn the_server_names_the_host_it_serves() {
    let ms = crate::ModSecurity::new();
    let rules = crate::RulesBuilder::new().build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.add_request_header(b"Host", b"public.test");
    let at = t.vars.server_name.offset();
    t.set_server_name(b"Admin.Test:8080");
    assert_eq!((t.vars.server_name.value(), t.vars.server_name.offset()), (&b"admin.test"[..], at));
    assert_eq!(t.vars.request_headers.resolve_first(b"host").as_deref(), Some(&b"public.test"[..]));
}

/// `SERVER_NAME` is the host as the server reads it: `Admin.Example.COM.`
/// is the virtual host `admin.example.com`. Before, it was the header
/// up to its first `:` as written, so a rule on the name of a host did
/// not match it in another case or with a dot, and an IPv6 literal
/// was cut at its first colon (`[2001`).
#[test]
fn server_name_is_the_host_as_the_server_reads_it() {
    // The origin is the place of the header's value.
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new().build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.add_request_header(b"Host", b" WWW.Example.com.:8080");
    assert_eq!((t.vars.server_name.value(), t.vars.server_name.offset()), (&b"www.example.com"[..], 7));
}

/// Each cookie is found where it is in the header. Before, the cookies
/// after one without `=` were placed one byte too far, and so were
/// those after a piece of whitespace only (by the length of its
/// whitespace), and the empty value of a cookie without `=` was
/// placed one byte after its name.
#[test]
fn cookies_are_found_where_they_are() {
    let s = |n: &str, v: &str, a: usize, b: usize| (n.to_string(), v.to_string(), a, b);
    assert_eq!(cookies("a=1;b=2"), [s("a", "1", 0, 2), s("b", "2", 4, 6)]);
    assert_eq!(cookies("foo; bar=1"), [s("foo", "", 0, 3), s("bar", "1", 5, 9)]);
    assert_eq!(cookies(" ; a=b"), [s("a", "b", 3, 5)]);
    assert_eq!(cookies(" c ;d=4 "), [s("c ", "", 1, 3), s("d", "4", 4, 6)]);
    assert_eq!(cookies(";;e=5;"), [s("e", "5", 2, 4)]);
}

/// A cookie with an empty name is a cookie: `=x` and `  =x` have the
/// value `x`, which the application receives. Before, the piece was
/// skipped, and no rule on `REQUEST_COOKIES` saw the value. A piece
/// with no name and no `=` is still nothing.
#[test]
fn a_cookie_with_an_empty_name_is_kept() {
    let s = |n: &str, v: &str, a: usize, b: usize| (n.to_string(), v.to_string(), a, b);
    assert_eq!(cookies("lang=en; =x"), [s("lang", "en", 0, 5), s("", "x", 9, 10)]);
    assert_eq!(cookies("lang=en;   =x"), [s("lang", "en", 0, 5), s("", "x", 11, 12)]);
    assert_eq!(cookies("=a=b;="), [s("", "a=b", 0, 1), s("", "", 5, 6)]);
    assert_eq!(cookies("a=1; ; b=2;;"), [s("a", "1", 0, 2), s("b", "2", 7, 9)]);
}
