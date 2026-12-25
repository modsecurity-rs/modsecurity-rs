//! `SecJwt`, in SecLang and in JSON.

use modsecurity_seclang::jwt::TokenSource;
use modsecurity_seclang::{Directive, JwtCheck, Source, SyntaxErrorKind, VariableName, json, statements};

fn check(directive: Directive<'_>) -> JwtCheck {
    match directive {
        Directive::Jwt(check) => check,
        other => panic!("another directive: {other:?}"),
    }
}

/// The check a line of SecLang gives, or the message of its error.
fn seclang(line: &str) -> Result<JwtCheck, String> {
    let source = Source::new(line.as_bytes());
    let mut statements = statements(&source);
    match statements.next().expect("a statement") {
        Ok(statement) => {
            assert!(statements.next().is_none(), "{line}");
            Ok(check(statement.directive))
        }
        Err(error) => Err(match error.kind {
            SyntaxErrorKind::Refused(message) => message,
            kind => format!("{kind:?} at {}", error.span.start),
        }),
    }
}

/// The check a directive written in JSON gives, or the message of its
/// error.
fn from_json(directive: &str) -> Result<JwtCheck, String> {
    let document = format!(r#"{{"directives": [{directive}]}}"#);
    let source = Source::new(document.as_bytes());
    let mut directives = json::directives(&source);
    match directives.next().expect("a directive") {
        Ok(statements) => Ok(check(statements.into_iter().next().unwrap().directive)),
        Err(error) => match error.kind {
            SyntaxErrorKind::Refused(message) => Err(message),
            kind => panic!("{kind:?}"),
        },
    }
}

fn source(variable: VariableName, key: &str) -> TokenSource {
    TokenSource { variable, key: key.to_string() }
}

/// Every option, in both forms.
#[test]
fn every_option() {
    let expected = JwtCheck {
        name: "api".to_string(),
        keys: "/etc/keys.json".to_string(),
        issuers: vec!["https://a.example.com/".to_string(), "b, c".to_string()],
        audiences: vec!["shop".to_string()],
        from: vec![
            source(VariableName::RequestHeaders, "Authorization"),
            source(VariableName::RequestCookies, "session"),
            source(VariableName::ArgsGet, "a:b"),
        ],
        leeway: Some(5),
        expiry_required: false,
    };
    let written = "SecJwt api \"keys:/etc/keys.json,issuer:https://a.example.com/,Issuer:'b, c', \\\n  audience:shop,\
                   from:REQUEST_HEADERS:Authorization,from:request_cookies:session,from:'ARGS_GET:a:b',\
                   leeway:5,exp:optional\"\n";
    assert_eq!(seclang(written), Ok(expected.clone()));
    let written = r#"{"directive": "SecJwt", "value": "api", "options": {
        "keys": "/etc/keys.json",
        "issuer": ["https://a.example.com/", "b, c"],
        "audience": ["shop"],
        "from": [
            {"name": "REQUEST_HEADERS", "key": "Authorization"},
            {"name": "REQUEST_COOKIES", "key": "session"},
            {"name": "ARGS_GET", "key": "a:b"}
        ],
        "leeway": 5,
        "exp": "optional"
    }}"#;
    assert_eq!(from_json(written), Ok(expected));
}

/// The keys are enough: any issuer and audience, a token in
/// `Authorization` with an expiry.
#[test]
fn what_is_not_given() {
    let expected = JwtCheck {
        name: "a-b_1".to_string(),
        keys: "k.json".to_string(),
        issuers: vec![],
        audiences: vec![],
        from: vec![source(VariableName::RequestHeaders, "Authorization")],
        leeway: None,
        expiry_required: true,
    };
    assert_eq!(seclang("SecJwt a-b_1 \"keys:k.json\""), Ok(expected.clone()));
    assert_eq!(seclang("secjwt \"a-b_1\" \" keys:'k.json' \"\r\n"), Ok(expected.clone()));
    let json = r#"{"directive": "secjwt", "value": "a-b_1", "options": {"keys": "k.json"}}"#;
    assert_eq!(from_json(json), Ok(expected));
}

#[test]
fn errors() {
    let from = "SecJwt: a token is read from REQUEST_HEADERS:name, REQUEST_COOKIES:name or ARGS_GET:name.";
    for (options, message) in [
        ("issuer:a", "SecJwt: the check api needs the option `keys'."),
        ("keys", "SecJwt: the option `keys' needs a value."),
        ("keys:", "SecJwt: the option `keys' needs a value."),
        ("keys:a,keys:b", "SecJwt: `keys' is given twice."),
        ("keys:a,key:b", "SecJwt: unknown option: key."),
        ("keys:a,leeway:-1", "SecJwt: invalid value for `leeway': -1 (a number of seconds)."),
        ("keys:a,exp:no", "SecJwt: invalid value for `exp': no (`required' or `optional')."),
        ("keys:a,from:REQUEST_HEADERS", from),
        ("keys:a,from:REQUEST_HEADERS:", from),
        // It is not read yet when a token is checked.
        ("keys:a,from:ARGS_POST:token", from),
        ("keys:a,from:NOTHING:token", "Expecting a variable, got: NOTHING"),
    ] {
        assert_eq!(seclang(&format!("SecJwt api \"{options}\"")), Err(message.to_string()), "{options}");
    }
    for name in ["a.b", "a:b", "'a'", "\"\""] {
        assert!(
            seclang(&format!("SecJwt {name} \"keys:a\"")).unwrap_err().contains("is not made of letters"),
            "{name}"
        );
    }
    // Without the options, or the quotes around them.
    for line in ["SecJwt", "SecJwt api", "SecJwt api keys:a", "SecJwt api \"\"", "SecJwt api \"keys:a"] {
        let error = seclang(line).unwrap_err();
        assert!(error.starts_with("InvalidInput") || error.starts_with("UnexpectedEndOfLine"), "{line}: {error}");
    }
}

#[test]
fn errors_in_json() {
    for (directive, message) in [
        (r#""value": "api""#, "SecJwt needs `options`"),
        (r#""options": {"keys": "a"}"#, "SecJwt needs `value`"),
        (r#""value": "a.b", "options": {"keys": "a"}"#, "is not made of letters"),
        (r#""value": "api", "options": {}"#, "missing field `keys`"),
        (r#""value": "api", "options": {"keys": "a", "aud": ["b"]}"#, "unknown field `aud`"),
        (r#""value": "api", "options": {"keys": "a", "from": [{"name": "REQUEST_BODY"}]}"#, "a token is read from"),
        (
            r#""value": "api", "options": {"keys": "a", "from": [{"name": "ARGS_GET", "key": "a", "exclude": true}]}"#,
            "a token is not read from an excluded",
        ),
    ] {
        let error = from_json(&format!(r#"{{"directive": "SecJwt", {directive}}}"#)).unwrap_err();
        assert!(error.contains(message), "{directive}: {error}");
    }
    let error = from_json(r#"{"directive": "SecRuleEngine", "value": "On", "options": {"keys": "a"}}"#).unwrap_err();
    assert!(error.contains("SecRuleEngine has no `options`"), "{error}");
}
