//! Compiling a document, and finding the operation of a request in it.

use serde_json::json;

use crate::spec::Miss;
use crate::{CompiledSpec, SpecError, Unmatched};

/// Build a spec whose paths all expose a GET with no parameters.
fn build_spec(templates: &[&str]) -> CompiledSpec {
    let paths: Vec<String> = templates
        .iter()
        .map(|t| format!(r#""{t}": {{"get": {{"responses": {{"200": {{"description": "ok"}}}}}}}}"#))
        .collect();
    let json = format!(
        r#"{{"openapi": "3.1.0", "info": {{"title": "t", "version": "1"}}, "paths": {{{}}}}}"#,
        paths.join(",")
    );
    CompiledSpec::from_json(&json).unwrap()
}

#[test]
fn multiple_params() {
    let spec = build_spec(&["/users/{userId}/posts/{postId}"]);
    let m = spec.find("GET", "/users/42/posts/99").unwrap();
    assert_eq!(m.template, "/users/{userId}/posts/{postId}");
    assert_eq!(m.params, vec![("userId", "42"), ("postId", "99")]);
}

#[test]
fn no_match_extra_segments() {
    let spec = build_spec(&["/users/{id}"]);
    assert!(spec.find("GET", "/users/123/extra").is_err());
}

#[test]
fn no_match_too_few_segments() {
    let spec = build_spec(&["/users/{id}"]);
    assert!(spec.find("GET", "/users").is_err());
}

#[test]
fn static_over_param_priority() {
    let spec = build_spec(&["/users/me", "/users/{id}"]);
    let m = spec.find("GET", "/users/me").unwrap();
    assert_eq!(m.template, "/users/me");
    assert!(m.params.is_empty());

    let m = spec.find("GET", "/users/123").unwrap();
    assert_eq!(m.template, "/users/{id}");
    assert_eq!(m.params, vec![("id", "123")]);
}

#[test]
fn different_param_names_at_same_position() {
    let spec = build_spec(&["/users/{id}", "/users/{userId}/posts"]);
    let m = spec.find("GET", "/users/5").unwrap();
    assert_eq!(m.params, vec![("id", "5")]);

    let m = spec.find("GET", "/users/5/posts").unwrap();
    assert_eq!(m.template, "/users/{userId}/posts");
    assert_eq!(m.params, vec![("userId", "5")]);
}

#[test]
fn param_with_suffix() {
    let spec = build_spec(&["/files/{name}.json"]);
    let m = spec.find("GET", "/files/report.json").unwrap();
    assert_eq!(m.params, vec![("name", "report")]);
    assert!(spec.find("GET", "/files/report.xml").is_err());
}

#[test]
fn duplicate_template_with_different_param_name_is_rejected() {
    let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/pets/{id}": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/pets/{petId}": {"get": {"responses": {"200": {"description": "ok"}}}}
    }}"#;
    assert!(matches!(CompiledSpec::from_json(json), Err(SpecError::PathTemplate(..))));
}

#[test]
fn multiple_routes() {
    let spec = build_spec(&["/users", "/users/{id}", "/posts", "/posts/{id}/comments"]);
    assert!(spec.find("GET", "/users").is_ok());
    assert!(spec.find("GET", "/users/5").is_ok());
    assert!(spec.find("GET", "/posts").is_ok());
    assert!(spec.find("GET", "/posts/1/comments").is_ok());
    assert!(spec.find("GET", "/other").is_err());
}

#[test]
fn trailing_slash() {
    let spec = build_spec(&["/users", "/posts/"]);
    assert!(spec.find("GET", "/users/").is_ok());
    assert!(spec.find("GET", "/posts").is_ok());
    assert!(spec.find("GET", "/posts/").is_ok());
}

#[test]
fn slash_variants_merge_or_conflict() {
    let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/users": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/users/": {"post": {"responses": {"200": {"description": "ok"}}}}
    }}"#;
    let spec = CompiledSpec::from_json(json).unwrap();
    assert!(spec.find("GET", "/users").is_ok());
    assert!(spec.find("POST", "/users").is_ok());

    let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/users": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/users/": {"get": {"responses": {"200": {"description": "ok"}}}}
    }}"#;
    assert!(matches!(CompiledSpec::from_json(json), Err(SpecError::PathTemplate(..))));
}

#[test]
fn head_falls_back_to_get() {
    let spec = build_spec(&["/users"]);
    assert!(spec.find("HEAD", "/users").is_ok());
    assert!(spec.find("head", "/users").is_ok());
    assert!(spec.find("OPTIONS", "/users").is_err());
}

#[test]
fn param_rejects_empty_segment() {
    let spec = build_spec(&["/users/{id}/posts"]);
    assert!(spec.find("GET", "/users//posts").is_err());
}

#[test]
fn root_path() {
    let spec = build_spec(&["/"]);
    assert!(spec.find("GET", "/").is_ok());
    assert!(spec.find("GET", "").is_ok());
}

#[test]
fn nested_component_refs_resolve() {
    let json = r##"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
      "components": {"schemas": {
        "Owner": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}},
        "Pet": {"type": "object", "properties": {"owner": {"$ref": "#/components/schemas/Owner"}}}
      }},
      "paths": {"/pets": {"post": {
        "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}},
        "responses": {"201": {"description": "ok"}}}}}}"##;
    let spec = CompiledSpec::from_json(json).expect("nested $ref must compile");
    let op = spec.find("POST", "/pets").unwrap().operation;
    let body = op.request_body.as_ref().unwrap();
    let validator = &body.content[0].schema.as_ref().unwrap().validator;
    assert!(validator.is_valid(&json!({"owner": {"name": "x"}})));
    assert!(!validator.is_valid(&json!({"owner": {}})));
}

#[test]
fn component_request_body_and_parameter_refs() {
    let json = r##"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
      "components": {
        "parameters": {"Page": {"name": "page", "in": "query", "schema": {"type": "integer"}}},
        "requestBodies": {"Pet": {"required": true, "content": {"application/json": {"schema": {"type": "object", "required": ["name"]}}}}}
      },
      "paths": {"/pets": {"post": {
        "parameters": [{"$ref": "#/components/parameters/Page"}],
        "requestBody": {"$ref": "#/components/requestBodies/Pet"},
        "responses": {"201": {"description": "ok"}}}}}}"##;
    let spec = CompiledSpec::from_json(json).unwrap();
    let op = spec.find("POST", "/pets").unwrap().operation;
    assert_eq!(op.query_params[0].name, "page");
    let body = op.request_body.as_ref().unwrap();
    assert!(body.required);
    let validator = &body.content[0].schema.as_ref().unwrap().validator;
    assert!(!validator.is_valid(&json!({})));
}

#[test]
fn reserved_header_params_are_ignored() {
    let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"get": {
        "parameters": [
            {"name": "Authorization", "in": "header", "required": true, "schema": {"type": "string"}},
            {"name": "X-Trace", "in": "header", "schema": {"type": "string"}}
        ],
        "responses": {"200": {"description": "ok"}}}}}}"#;
    let spec = CompiledSpec::from_json(json).unwrap();
    let op = spec.find("GET", "/x").unwrap().operation;
    let names: Vec<&str> = op.header_params.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["X-Trace"]);
}

#[test]
fn unresolvable_path_level_param_ref_is_an_error() {
    let json = r##"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/x": {
        "parameters": [{"$ref": "#/components/parameters/Missing"}],
        "get": {"responses": {"200": {"description": "ok"}}}}}}"##;
    assert!(matches!(CompiledSpec::from_json(json), Err(SpecError::RefResolution(_))));
}

#[test]
fn unknown_keywords_survive_compilation() {
    // Keywords oas-typed parsers tend to drop must still be enforced.
    let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"post": {
        "requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "not": {"required": ["forbidden"]},
            "patternProperties": {"^n_": {"type": "integer"}}
        }}}},
        "responses": {"200": {"description": "ok"}}}}}}"#;
    let spec = CompiledSpec::from_json(json).unwrap();
    let op = spec.find("POST", "/x").unwrap().operation;
    let v = &op.request_body.as_ref().unwrap().content[0].schema.as_ref().unwrap().validator;
    assert!(!v.is_valid(&json!({"forbidden": 1})));
    assert!(!v.is_valid(&json!({"n_a": "x"})));
    assert!(v.is_valid(&json!({"n_a": 1})));
}

#[test]
fn from_json_parse_error() {
    assert!(matches!(CompiledSpec::from_json("not json"), Err(SpecError::Parse(_))));
}

#[test]
fn yaml_documents_compile() {
    let spec = CompiledSpec::from_yaml(
        r#"
openapi: 3.0.3
info: {title: t, version: "1"}
components:
  schemas:
    Pet: &pet
      type: object
      required: [name]
      properties:
        name: {type: string}
paths:
  /pets:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: *pet
      responses:
        200: {description: ok}
"#,
    )
    .unwrap();
    let op = spec.find("POST", "/pets").unwrap().operation;
    let v = &op.request_body.as_ref().unwrap().content[0].schema.as_ref().unwrap().validator;
    assert!(v.is_valid(&json!({"name": "Rex"})));
    assert!(!v.is_valid(&json!({})));

    assert!(matches!(CompiledSpec::from_yaml("openapi: [").unwrap_err(), SpecError::Parse(_)));
}

/// A merge key (`<<`) merges, at any depth, and keys that are numbers
/// are strings. (`<<` was a property name, and the merged constraints
/// were lost.) A tag, a key that is not a scalar and a number JSON
/// cannot hold are load errors.
#[test]
fn yaml_merge_keys_and_scalars() {
    let spec = CompiledSpec::from_yaml(
        r#"
openapi: 3.0.4
info: {title: t, version: "1"}
x-base: &base
  type: object
  required: [name]
  properties:
    name: {type: string, maxLength: 3}
paths:
  /pets:
    post:
      requestBody:
        content:
          application/json:
            schema:
              <<: *base
              additionalProperties: false
      responses:
        200: {description: ok}
"#,
    )
    .unwrap();
    let op = spec.find("POST", "/pets").unwrap().operation;
    let v = &op.request_body.as_ref().unwrap().content[0].schema.as_ref().unwrap().validator;
    assert!(v.is_valid(&json!({"name": "Rex"})));
    assert!(!v.is_valid(&json!({"name": "Rexy"})));
    assert!(!v.is_valid(&json!({})));
    assert!(!v.is_valid(&json!({"name": "Rex", "other": 1})));
    let responses = &spec.document["paths"]["/pets"]["post"]["responses"];
    assert!(responses.get("200").is_some());

    let refused = |yaml: &str| {
        let doc = format!("openapi: 3.0.4\ninfo: {{title: t, version: '1'}}\npaths: {{}}\n{yaml}\n");
        matches!(CompiledSpec::from_yaml(&doc), Err(SpecError::Parse(_)))
    };
    assert!(!refused("x-n: 1"));
    assert!(refused("x-t: !custom 5"));
    assert!(refused("x-k: {[1]: a}"));
    assert!(refused("x-n: .nan"));
    assert!(refused("x-k: {a: 1, a: 2}"));
    assert!(refused("x-m: {<<: 1}"));

    // A key is its text; an earlier map of a merge list wins.
    let spec = CompiledSpec::from_yaml(
        "openapi: 3.0.4\ninfo: {title: t, version: '1'}\npaths: {}\n\
             x-k: {0x1F: a, 1.10: b, ~: c, true: d}\n\
             x-m: {<<: [{a: 1, b: 1}, {a: 2, c: 2}], b: 0}\n",
    )
    .unwrap();
    assert_eq!(spec.document["x-k"], json!({"0x1F": "a", "1.10": "b", "~": "c", "true": "d"}));
    assert_eq!(spec.document["x-m"], json!({"a": 1, "b": 0, "c": 2}));
}

fn spec_with_servers(servers: &str) -> CompiledSpec {
    CompiledSpec::from_json(&format!(
        r#"{{"openapi": "3.1.0", "info": {{"title": "t", "version": "1"}}, "servers": {servers},
            "paths": {{"/pets": {{"get": {{"responses": {{"200": {{"description": "ok"}}}}}}}}}}}}"#
    ))
    .unwrap()
}

/// Every value of a variable's `enum` is a server, besides its
/// `default` (only the default was).
#[test]
fn server_paths_prefix_every_route() {
    let spec = spec_with_servers(
        r#"[{"url": "https://api.example.com/v1/"}, {"url": "/v2"},
            {"url": "https://{env}.example.com/{version}", "variables": {
                "env": {"default": "prod"}, "version": {"default": "v3", "enum": ["v3", "v4"]}}}]"#,
    );
    assert_eq!(spec.servers, ["/v1", "/v2", "/v3", "/v4"]);
    for path in ["/v1/pets", "/v2/pets/", "/v3/pets", "/v4/pets"] {
        assert!(spec.find("GET", path).is_ok(), "{path}");
    }
    assert_eq!(spec.find("GET", "/pets").err(), Some(Miss::Unmatched(Unmatched::Path)), "base path is required");
    assert_eq!(
        spec.find("GET", "/v10/pets").err(),
        Some(Miss::Unmatched(Unmatched::Path)),
        "prefix must end at a segment"
    );
}

/// A server without a path serves at the root, also beside servers
/// with one (it was dropped when another had a path). A relative URL
/// is taken from the root.
#[test]
fn servers_without_a_path_serve_at_the_root() {
    let spec = spec_with_servers(r#"[{"url": "https://api.example.com"}, {"url": "/"}]"#);
    assert_eq!(spec.servers, [""]);
    assert!(spec.find("GET", "/pets").is_ok());

    let spec = spec_with_servers(r#"[{"url": "https://api.example.com"}, {"url": "/v1"}]"#);
    assert_eq!(spec.servers, ["/v1", ""]);
    assert!(spec.find("GET", "/pets").is_ok());
    assert!(spec.find("GET", "/v1/pets").is_ok());

    let longest_first = spec_with_servers(r#"[{"url": "/api"}, {"url": "/api/v1"}]"#);
    assert_eq!(longest_first.servers, ["/api/v1", "/api"]);
    assert!(longest_first.find("GET", "/api/v1/pets").is_ok());
    assert!(longest_first.find("GET", "/api/pets").is_ok());

    let relative = spec_with_servers(r#"[{"url": "v1"}, {"url": "./v2/"}, {"url": "//cdn.example.com/v3?x#y"}]"#);
    assert_eq!(relative.servers, ["/v1", "/v2", "/v3"]);
    assert!(CompiledSpec::from_json(
        r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": "../v1"}], "paths": {}}"#
    )
    .is_err());
}

/// The servers of a Path Item replace the document's, and those of an
/// operation replace both (they were ignored).
#[test]
fn servers_are_overridden_below() {
    let spec = CompiledSpec::from_json(
        r#"{"openapi": "3.0.4", "info": {"title": "t", "version": "1"}, "servers": [{"url": "/api"}],
        "paths": {
            "/pets": {"servers": [{"url": "/pets-api"}],
                "get": {"responses": {"200": {"description": "ok"}}},
                "post": {"servers": [{"url": "/write"}], "responses": {"200": {"description": "ok"}}}},
            "/owners": {"get": {"responses": {"200": {"description": "ok"}}}}
        }}"#,
    )
    .unwrap();
    assert!(spec.find("GET", "/pets-api/pets").is_ok());
    assert!(spec.find("POST", "/write/pets").is_ok());
    assert!(spec.find("GET", "/api/owners").is_ok());
    assert_eq!(spec.find("GET", "/api/pets").err(), Some(Miss::Unmatched(Unmatched::Path)));
    assert_eq!(
        spec.find("POST", "/pets-api/pets").err(),
        Some(Miss::Unmatched(Unmatched::Method { allowed: vec!["GET".into()] }))
    );
    assert_eq!(
        spec.find("GET", "/write/pets").err(),
        Some(Miss::Unmatched(Unmatched::Method { allowed: vec!["POST".into()] }))
    );
}

#[test]
fn server_variables_need_defaults() {
    let err = CompiledSpec::from_json(
        r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
            "servers": [{"url": "/{v}", "variables": {"v": {"enum": ["a"]}}}], "paths": {}}"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("server variable 'v' has no default"), "{err}");

    let undeclared = CompiledSpec::from_json(
        r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
            "servers": [{"url": "/{v}"}], "paths": {}}"#,
    );
    assert!(undeclared.is_err());
}

#[test]
fn operation_and_most_specific_media_type() {
    let json = r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/pets/{id}": {"post": {
        "requestBody": {"content": {
            "*/*": {},
            "application/*": {},
            "application/json": {"schema": {"type": "object", "required": ["name"]}}
        }},
        "responses": {"200": {"description": "ok"}}}}}}"#;
    let spec = CompiledSpec::from_json(json).unwrap();
    let op = spec.find("post", "/pets/1").unwrap().operation;
    assert!(spec.find("DELETE", "/pets/1").is_err());
    assert!(spec.find("POST", "/pets").is_err());

    let body = op.request_body.as_ref().unwrap();
    let pick = |ct: &str| body.find_media_type(&ct.parse().unwrap()).unwrap().name.to_string();
    assert_eq!(pick("application/json"), "application/json");
    assert_eq!(pick("application/xml"), "application/*");
    assert_eq!(pick("text/plain"), "*/*");
}
