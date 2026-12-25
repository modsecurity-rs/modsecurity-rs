//! Whole requests against small documents: finding the operation, and its
//! parameters and body.

use crate::{
    CompiledSpec, ErrorClass, Location, Match, Request, SpecError, Unmatched, ValidationResult, Violation,
    validate_request,
};

const SPEC: &str = r#"{
  "openapi": "3.1.0",
  "info": { "title": "Test API", "version": "1.0" },
  "paths": {
"/users": {
  "get": {
    "parameters": [
      { "name": "page", "in": "query", "required": true, "schema": { "type": "integer" } },
      { "name": "limit", "in": "query", "schema": { "type": "integer" } }
    ],
    "responses": { "200": { "description": "OK" } }
  },
  "post": {
    "requestBody": {
      "required": true,
      "content": {
        "application/json": {
          "schema": {
            "type": "object",
            "required": ["name"],
            "properties": {
              "name": { "type": "string" },
              "email": { "type": "string" }
            }
          }
        }
      }
    },
    "responses": { "201": { "description": "Created" } }
  }
},
"/users/{id}": {
  "get": {
    "parameters": [
      { "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } }
    ],
    "responses": { "200": { "description": "OK" } }
  }
}
  }
}"#;

fn spec() -> CompiledSpec {
    CompiledSpec::from_json(SPEC).unwrap()
}

fn get(path: &str, query: Option<&str>) -> ValidationResult {
    validate_request(&spec(), &Request { method: "GET", path, query, headers: &[], body: None })
}

fn post(content_type: &str, body: Option<&[u8]>) -> ValidationResult {
    let headers = [("Content-Type".to_string(), content_type.to_string())];
    validate_request(&spec(), &Request { method: "POST", path: "/users", query: None, headers: &headers, body })
}

fn violations(result: ValidationResult) -> Vec<Violation> {
    match result {
        ValidationResult::Invalid(v) => v,
        other => panic!("expected violations, got {other:?}"),
    }
}

/// A body whose Content-Type is refused is not decoded: the only
/// violation is the Content-Type. (Its JSON syntax was checked too,
/// with no schema.) And an operation whose body declares no media
/// type refuses a body.
#[test]
fn a_refused_body_is_not_decoded() {
    let v = violations(post("text/plain", Some(b"{")));
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].class, ErrorClass::UnsupportedMediaType);

    let spec = CompiledSpec::from_json(
        r#"{"openapi": "3.0.4", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"post": {
            "requestBody": {"content": {}}, "responses": {"200": {"description": "ok"}}}}}}"#,
    )
    .unwrap();
    let headers = [("Content-Type".to_string(), "application/json".to_string())];
    let request = Request { method: "POST", path: "/x", query: None, headers: &headers, body: Some(b"{}") };
    let v = violations(validate_request(&spec, &request));
    assert_eq!(v[0].class, ErrorClass::UnsupportedMediaType);
}

/// A key twice in an object is a syntax error: one backend reads the
/// first, another the last. (The last was validated.)
#[test]
fn a_key_twice_in_a_body() {
    let v = violations(post("application/json", Some(br#"{"name": "a", "name": "b"}"#)));
    assert_eq!(v.len(), 1);
    assert_eq!((v[0].class, v[0].detail.as_deref()), (ErrorClass::InvalidSyntax, Some("invalid_json")));
}

/// A body sent to an operation that declares none is refused; in a 3.0
/// document a `requestBody` on GET, HEAD or DELETE is ignored, as the
/// specification says, and in 3.1 it is used.
#[test]
fn a_body_where_none_is_declared() {
    let headers = [("Content-Type".to_string(), "application/json".to_string())];
    let request = |method, body| Request { method, path: "/users", query: Some("page=1"), headers: &headers, body };
    let v = violations(validate_request(&spec(), &request("GET", Some(b"{}"))));
    assert_eq!((v[0].class, v[0].detail.as_deref()), (ErrorClass::ConstraintViolation, Some("unexpected_body")));
    assert!(validate_request(&spec(), &request("GET", Some(b""))).is_valid());
    assert!(validate_request(&spec(), &request("GET", None)).is_valid());

    let doc = |version: &str| {
        CompiledSpec::from_json(&format!(
            r#"{{"openapi": "{version}", "info": {{"title": "t", "version": "1"}}, "paths": {{"/users": {{
                "get": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"type": "object"}}}}}}}},
                    "responses": {{"200": {{"description": "ok"}}}}}},
                "delete": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"type": "object"}}}}}}}},
                    "responses": {{"200": {{"description": "ok"}}}}}}}}}}}}"#
        ))
        .unwrap()
    };
    for method in ["GET", "HEAD", "DELETE"] {
        assert!(!validate_request(&doc("3.0.4"), &request(method, Some(b"{}"))).is_valid(), "{method}");
        assert!(validate_request(&doc("3.1.1"), &request(method, Some(b"{}"))).is_valid(), "{method}");
        assert!(!validate_request(&doc("3.1.1"), &request(method, Some(b"[]"))).is_valid(), "{method}");
    }
}

/// A parameter with `content` is a document of its media type,
/// validated against its schema (only its presence was checked). A
/// parameter must have `schema` or `content`, not both, and `content`
/// one entry.
#[test]
fn a_content_parameter_is_validated() {
    let doc = |parameter: &str| {
        CompiledSpec::from_json(&format!(
            r#"{{"openapi": "3.0.4", "info": {{"title": "t", "version": "1"}}, "paths": {{"/x": {{"get": {{
                "parameters": [{parameter}], "responses": {{"200": {{"description": "ok"}}}}}}}}}}}}"#
        ))
    };
    let json = r#"{"application/json": {"schema": {"type": "object", "properties": {"a": {"type": "integer"}}}}}"#;
    let spec = doc(&format!(r#"{{"name": "f", "in": "query", "content": {json}}}"#)).unwrap();
    let get = |query: &str| {
        validate_request(&spec, &Request { method: "GET", path: "/x", query: Some(query), headers: &[], body: None })
    };
    assert!(get("f=%7B%22a%22%3A1%7D").is_valid());
    assert_eq!(violations(get("f=%7B%22a%22%3A%22x%22%7D"))[0].class, ErrorClass::InvalidType);
    assert_eq!(violations(get("f=%7B"))[0].detail.as_deref(), Some("invalid_json"));
    assert_eq!(violations(get("f=1&f=%7B%7D"))[0].class, ErrorClass::InvalidType);

    let header = doc(r#"{"name": "X-F", "in": "header", "content": {"text/plain": {"schema": {"maxLength": 3}}}}"#);
    let spec = header.unwrap();
    let headers = [("x-f".to_string(), "abcd".to_string())];
    let request = Request { method: "GET", path: "/x", query: None, headers: &headers, body: None };
    assert_eq!(violations(validate_request(&spec, &request))[0].class, ErrorClass::ConstraintViolation);

    for refused in [
        format!(r#"{{"name": "f", "in": "query", "schema": {{}}, "content": {json}}}"#),
        r#"{"name": "f", "in": "query"}"#.to_string(),
        r#"{"name": "f", "in": "query", "content": {}}"#.to_string(),
        r#"{"name": "f", "in": "query", "content": {"text/plain": {}, "application/json": {}}}"#.to_string(),
    ] {
        assert!(matches!(doc(&refused), Err(SpecError::Parse(_))), "{refused}");
    }
}

/// The formats of OpenAPI 3.0.4 that constrain a value are checked
/// (none was), and named in the violation.
#[test]
fn formats_are_checked() {
    let spec = CompiledSpec::from_json(
        r#"{"openapi": "3.0.4", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"get": {
            "parameters": [
                {"name": "n", "in": "query", "schema": {"type": "integer", "format": "int32"}},
                {"name": "d", "in": "query", "schema": {"type": "string", "format": "date"}},
                {"name": "e", "in": "query", "schema": {"type": "string", "format": "email"}}
            ],
            "responses": {"200": {"description": "ok"}}}}}}"#,
    )
    .unwrap();
    let get = |query: &str| {
        validate_request(&spec, &Request { method: "GET", path: "/x", query: Some(query), headers: &[], body: None })
    };
    assert!(get("n=2147483647&d=2026-12-20&e=not-an-email").is_valid());
    let v = violations(get("n=2147483648"));
    assert_eq!((v[0].class, v[0].detail.as_deref()), (ErrorClass::ConstraintViolation, Some("format_violation:int32")));
    assert_eq!(violations(get("d=2026-13-01"))[0].detail.as_deref(), Some("format_violation:date"));
}

/// A `pattern` whose match the regex engine gives up on (the backtrack
/// limit) refuses the value when the answer would decide it.
#[test]
fn an_unfinished_pattern_match_refuses() {
    let spec = CompiledSpec::from_json(
        r#"{"openapi": "3.0.4", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"get": {
            "parameters": [{"name": "s", "in": "query",
                "schema": {"type": "string", "pattern": "^(a|aa)+\\1$"}}],
            "responses": {"200": {"description": "ok"}}}}}}"#,
    )
    .unwrap();
    let get = |query: &str| {
        validate_request(&spec, &Request { method: "GET", path: "/x", query: Some(query), headers: &[], body: None })
    };
    assert!(get("s=aaaa").is_valid());
    let v = violations(get(&format!("s={}c", "a".repeat(40))));
    assert_eq!(
        (v[0].class, v[0].detail.as_deref()),
        (ErrorClass::ConstraintViolation, Some("pattern_backtrack_limit"))
    );
}

/// A `#`, a dot segment or an empty segment in the path, and a `#` in
/// the query string, are refused.
#[test]
fn ambiguous_targets_are_refused() {
    for path in ["/users/../users", "/users/%2e%2E", "/users/./42", "//users", "/users//42", "/users#x"] {
        let Match::Refused(v) = spec().match_operation("GET", path) else { panic!("{path}") };
        assert_eq!((v.location, v.class), (Location::Path, ErrorClass::InvalidEncoding), "{path}");
    }
    assert!(matches!(spec().match_operation("GET", "/users/42/"), Match::Operation(_)));
    // Dots that are not a whole segment are a value as any other.
    assert!(matches!(spec().match_operation("GET", "/users/.x"), Match::Operation(_)));
    let v = violations(get("/users", Some("page=1#&page=x")));
    assert_eq!((v[0].location, v[0].detail.as_deref()), (Location::Query, Some("fragment")));
}

/// A template with two parameters in a segment loads and matches
/// (it was a load error); a path two templates match, or one that
/// splits two ways, is refused.
#[test]
fn several_parameters_in_a_segment() {
    let doc = |paths: &str| {
        CompiledSpec::from_json(&format!(
            r#"{{"openapi": "3.0.4", "info": {{"title": "t", "version": "1"}}, "paths": {{{paths}}}}}"#
        ))
        .unwrap()
    };
    let file = r#""/files/{name}.{ext}": {"get": {"parameters": [
        {"name": "name", "in": "path", "required": true, "schema": {"type": "string"}},
        {"name": "ext", "in": "path", "required": true, "schema": {"enum": ["pdf", "txt"]}}],
        "responses": {"200": {"description": "ok"}}}}"#;
    let spec = doc(file);
    let get = |spec: &CompiledSpec, path: &str| {
        validate_request(spec, &Request { method: "GET", path, query: None, headers: &[], body: None })
    };
    assert!(get(&spec, "/files/report.pdf").is_valid());
    assert_eq!(violations(get(&spec, "/files/report.exe"))[0].target, "ext");
    assert_eq!(violations(get(&spec, "/files/a.b.pdf"))[0].detail.as_deref(), Some("ambiguous_path"));
    assert!(matches!(get(&spec, "/files/report"), ValidationResult::Unmatched(Unmatched::Path)));

    let id = r#""/files/{id}": {"get": {"responses": {"200": {"description": "ok"}}}}"#;
    let latest = r#""/files/latest.pdf": {"get": {"responses": {"200": {"description": "ok"}}}}"#;
    let spec = doc(&format!("{file}, {id}, {latest}"));
    assert_eq!(violations(get(&spec, "/files/report.pdf"))[0].detail.as_deref(), Some("ambiguous_path"));
    assert!(get(&spec, "/files/report").is_valid());
    // A concrete path wins.
    assert!(get(&spec, "/files/latest.pdf").is_valid());
}

#[test]
fn valid_get_request() {
    assert!(get("/users", Some("page=1&limit=10")).is_valid());
    assert!(get("/users/42", None).is_valid());
}

#[test]
fn unmatched_path_and_method() {
    let result = get("/nonexistent", None);
    assert!(matches!(result, ValidationResult::Unmatched(Unmatched::Path)));
    assert_eq!(result.http_status(), Some(404));

    let result =
        validate_request(&spec(), &Request { method: "DELETE", path: "/users", query: None, headers: &[], body: None });
    assert!(matches!(
        &result,
        ValidationResult::Unmatched(Unmatched::Method { allowed }) if allowed == &["GET", "POST"]
    ));
    assert_eq!(result.http_status(), Some(405));
}

#[test]
fn missing_required_query_param() {
    let result = get("/users", Some("limit=10"));
    assert_eq!(result.http_status(), Some(400));
    let v = violations(result);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].location, Location::Query);
    assert_eq!(v[0].class, ErrorClass::MissingRequired);
    assert_eq!(v[0].target, "page");
}

#[test]
fn wrongly_typed_query_param() {
    let v = violations(get("/users", Some("page=abc")));
    assert_eq!(v[0].location, Location::Query);
    assert_eq!(v[0].class, ErrorClass::InvalidType);
    assert_eq!(v[0].target, "page");
    assert!(v[0].message.contains("query parameter 'page'"), "{}", v[0].message);
}

#[test]
fn body_validation() {
    assert!(post("application/json", Some(br#"{"name": "Alice"}"#)).is_valid());

    let v = violations(post("application/json", None));
    assert_eq!((v[0].location, v[0].class), (Location::Body, ErrorClass::MissingRequired));
    assert_eq!(v[0].target, "");

    let v = violations(post("application/json", Some(br#"{"email": "a@example.com"}"#)));
    assert_eq!((v[0].location, v[0].class), (Location::Body, ErrorClass::MissingRequired));
    assert_eq!(v[0].target, "/name");

    // The media type is matched case-insensitively, so the schema applies.
    assert_eq!(
        post("Application/JSON; charset=utf-8", Some(br#"{"email": "a@example.com"}"#)).http_status(),
        Some(400)
    );

    let result = post("text/plain", Some(b"not json"));
    assert_eq!(result.http_status(), Some(415));
    let v = violations(result);
    assert_eq!((v[0].location, v[0].class), (Location::Header, ErrorClass::UnsupportedMediaType));
    assert_eq!(v[0].target, "content-type");
}

#[test]
fn parameters_and_body_validate_separately() {
    let spec = spec();
    let Match::Operation(op) = spec.match_operation("POST", "/users") else {
        panic!("expected a match");
    };
    assert_eq!(op.template, "/users");
    assert!(op.validate_parameters(None, &[]).is_empty());
    let v = op.validate_body(Some("application/json"), Some(b"{}"));
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].target, "/name");

    let Match::Operation(op) = spec.match_operation("GET", "/users/7") else {
        panic!("expected a match");
    };
    assert_eq!(op.path_params, [("id", "7".to_string())]);
    assert!(op.validate_body(None, None).is_empty(), "GET declares no body");
    assert_eq!(op.undeclared_query_parameters("id=1&x=2&x=3"), ["id", "x"]);
}

#[test]
fn path_segments_are_decoded_individually() {
    let spec = spec();
    let Match::Operation(op) = spec.match_operation("GET", "/users/%34%32") else {
        panic!("expected a match");
    };
    assert_eq!(op.path_params, [("id", "42".to_string())]);
    assert!(op.validate_parameters(None, &[]).is_empty());

    // An encoded slash stays inside the segment and is not an integer.
    let Match::Operation(op) = spec.match_operation("GET", "/users/4%2F2") else {
        panic!("expected a match");
    };
    assert_eq!(op.path_params, [("id", "4%2F2".to_string())]);
    assert_eq!(op.validate_parameters(None, &[]).len(), 1);
    assert!(matches!(spec.match_operation("GET", "/users%2F42"), Match::Unmatched(Unmatched::Path)));
}

#[test]
fn undeclared_query_parameters_are_unique() {
    let spec = spec();
    let Match::Operation(op) = spec.match_operation("GET", "/users") else {
        panic!("expected a match");
    };
    assert_eq!(op.undeclared_query_parameters("x=1&y=2&x=3&page=1"), ["x", "y"]);
}
