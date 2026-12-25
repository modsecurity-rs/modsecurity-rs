//! Compiling a document: its operations with their parameters, bodies and
//! servers, each `$ref` followed and each schema compiled.

use std::collections::HashMap;

use mime::Mime;
use serde_json::Value;

use super::document::{Document, Node};
use super::error::{Location, SpecError};
use super::path::without_trailing_slash;
use super::router::Router;
use super::spec::{CompiledSpec, MediaType, Operation, Param, ParamStyle, RequestBody, Route};
use super::{dialect, servers};

const METHODS: [&str; 8] = ["get", "put", "post", "delete", "options", "head", "patch", "trace"];

pub fn compile(mut root: Value) -> Result<CompiledSpec, SpecError> {
    let openapi_30 = is_openapi_30(&root)?;
    let root_servers = servers::paths(root.get("servers"))?.unwrap_or_else(|| vec![String::new()]);

    if openapi_30 {
        dialect::apply_openapi_30(&mut root)?;
    }
    dialect::strip_read_only_required(&mut root);

    let document = Document::new(root)?;
    let mut routes: Vec<Route> = Vec::new();
    // A document without `paths` has no operations.
    if let Some(paths) = document.root().child("paths") {
        let templates = paths.value.as_object().ok_or_else(|| SpecError::Parse("'paths' must be an object".into()))?;
        for template in templates.keys() {
            let item = document.follow(paths.child(template).expect("a key of `paths`"))?;
            let operations = compile_path_item(&document, &item, &root_servers, openapi_30)?;
            add_route(&mut routes, Route { template: template.clone(), operations })?;
        }
    }

    let mut router = Router::default();
    for (index, Route { template, .. }) in routes.iter().enumerate() {
        router
            .insert(without_trailing_slash(template), index)
            .map_err(|e| SpecError::PathTemplate(template.clone(), e))?;
    }

    let operations = routes.iter().flat_map(|route| route.operations.values());
    let mut servers: Vec<String> = operations.flat_map(|op| op.servers.iter().cloned()).collect();
    servers.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    servers.dedup();

    Ok(CompiledSpec { servers, routes, router, document: document.root })
}

/// Whether the document is OpenAPI 3.0, whose schemas are a dialect of
/// their own, or a later 3.x.
fn is_openapi_30(root: &Value) -> Result<bool, SpecError> {
    if !root.is_object() {
        return Err(SpecError::Parse("OpenAPI document must be a JSON object".to_string()));
    }
    let version = root
        .get("openapi")
        .and_then(Value::as_str)
        .ok_or_else(|| SpecError::Parse("missing 'openapi' version field".to_string()))?;
    if !version.starts_with("3.") {
        return Err(SpecError::Parse(format!(
            "unsupported OpenAPI version '{version}'; only 3.0.x and 3.1.x are supported"
        )));
    }
    Ok(version.starts_with("3.0"))
}

/// Add a route, or its operations to the route of the same path: `/users`
/// and `/users/` are one.
fn add_route(routes: &mut Vec<Route>, route: Route) -> Result<(), SpecError> {
    let path = without_trailing_slash(&route.template);
    let Some(existing) = routes.iter_mut().find(|r| without_trailing_slash(&r.template) == path) else {
        routes.push(route);
        return Ok(());
    };
    for (method, operation) in route.operations {
        if existing.operations.contains_key(&method) {
            return Err(SpecError::PathTemplate(
                route.template,
                format!(
                    "{method} is already declared on '{}', which differs only by a trailing slash",
                    existing.template
                ),
            ));
        }
        existing.operations.insert(method, operation);
    }
    Ok(())
}

/// The operations of a Path Item, by method.
fn compile_path_item(
    document: &Document,
    item: &Node<'_>,
    root_servers: &[String],
    openapi_30: bool,
) -> Result<HashMap<String, Operation>, SpecError> {
    let item_params = declared_params(document, item)?;
    let item_servers = servers::paths(item.value.get("servers"))?.unwrap_or_else(|| root_servers.to_vec());

    let mut operations = HashMap::new();
    for method in METHODS {
        let Some(node) = item.child(method).filter(|node| node.value.is_object()) else {
            continue;
        };
        let mut operation = Operation {
            path_params: Vec::new(),
            query_params: Vec::new(),
            header_params: Vec::new(),
            cookie_params: Vec::new(),
            request_body: None,
            servers: Vec::new(),
        };
        for param in override_params(item_params.clone(), declared_params(document, &node)?) {
            if param.location == "header" && is_ignored_header(param.name) {
                continue;
            }
            let param = compile_param(document, &param)?;
            let params = match param.location {
                Location::Path => &mut operation.path_params,
                Location::Query => &mut operation.query_params,
                Location::Header => &mut operation.header_params,
                Location::Cookie => &mut operation.cookie_params,
                Location::Body => unreachable!("not a location `compile_param` gives"),
            };
            params.push(param);
        }
        // OpenAPI 3.0.4, Operation Object, `requestBody`: "In other cases
        // where the HTTP spec is vague (such as GET, HEAD and DELETE),
        // `requestBody` SHALL be ignored by consumers." (3.1.1 permits it:
        // "does not have well-defined semantics and SHOULD be avoided if
        // possible".) Ignored, the operation has no body, so a body sent to
        // it is refused.
        let ignores_body = openapi_30 && matches!(method, "get" | "head" | "delete");
        if !ignores_body && let Some(body) = node.child("requestBody") {
            operation.request_body = Some(compile_request_body(document, &document.follow(body)?)?);
        }
        operation.servers = servers::paths(node.value.get("servers"))?.unwrap_or_else(|| item_servers.clone());

        operations.insert(method.to_ascii_uppercase(), operation);
    }
    Ok(operations)
}

/// A Parameter Object: what tells it from the others, and where it is.
#[derive(Clone)]
struct DeclaredParam<'d> {
    name: &'d str,
    /// The text of `in`.
    location: &'d str,
    node: Node<'d>,
}

/// The `parameters` of a Path Item or an operation.
fn declared_params<'d>(document: &'d Document, owner: &Node<'d>) -> Result<Vec<DeclaredParam<'d>>, SpecError> {
    let Some(list) = owner.child("parameters") else {
        return Ok(Vec::new());
    };
    let Some(entries) = list.value.as_array() else {
        return Err(SpecError::Parse(format!("'parameters' at {} must be an array", list.pointer)));
    };
    let read = |(index, value)| {
        let node = document.follow(Node { pointer: format!("{}/{index}", list.pointer), value })?;
        let name =
            node.text("name").ok_or_else(|| SpecError::Parse(format!("parameter at {} has no name", node.pointer)))?;
        let location = node.text("in").ok_or_else(|| SpecError::Parse(format!("parameter '{name}' has no 'in'")))?;
        Ok(DeclaredParam { name, location, node })
    };
    entries.iter().enumerate().map(read).collect()
}

/// The parameters of an operation: those of its Path Item, where it has none
/// of the same name and location, and its own.
fn override_params<'d>(mut params: Vec<DeclaredParam<'d>>, own: Vec<DeclaredParam<'d>>) -> Vec<DeclaredParam<'d>> {
    for param in own {
        match params.iter_mut().find(|p| p.name == param.name && p.location == param.location) {
            Some(overridden) => *overridden = param,
            None => params.push(param),
        }
    }
    params
}

/// OpenAPI: header parameters named Accept, Content-Type or Authorization
/// are ignored; those headers are governed by other parts of the spec.
fn is_ignored_header(name: &str) -> bool {
    ["accept", "content-type", "authorization"].iter().any(|h| name.eq_ignore_ascii_case(h))
}

fn compile_param(document: &Document, param: &DeclaredParam<'_>) -> Result<Param, SpecError> {
    let DeclaredParam { name, location, node } = param;
    let invalid = |why: &str| SpecError::Parse(format!("parameter '{name}' {why}"));

    // OpenAPI 3.0.4, Parameter Object: "Parameter Objects MUST include
    // either a `content` field or a `schema` field, but not both", and of
    // `content`: "The map MUST only contain one entry."
    let (schema, content_type) = match (node.child("schema"), node.child("content")) {
        (Some(schema), None) => (Some(schema), None),
        (None, Some(content)) => {
            let entries = content
                .value
                .as_object()
                .filter(|c| c.len() == 1)
                .ok_or_else(|| invalid("has a 'content' that is not a map of one entry, which OpenAPI requires"))?;
            let media_type = entries.keys().next().expect("one entry");
            let mime: Mime =
                media_type.parse().map_err(|e| invalid(&format!("has an invalid media type '{media_type}': {e}")))?;
            // A Media Type Object's schema is optional: without one, only
            // the presence of the parameter is checked.
            (content.child(media_type).and_then(|media| media.child("schema")), Some(mime))
        }
        (Some(_), Some(_)) => return Err(invalid("has both 'schema' and 'content', which OpenAPI forbids")),
        (None, None) => return Err(invalid("has neither 'schema' nor 'content', which OpenAPI requires")),
    };
    let schema = schema.map(|schema| document.schema(&schema)).transpose()?;

    let location = match *location {
        "path" => Location::Path,
        "query" => Location::Query,
        "header" => Location::Header,
        "cookie" => Location::Cookie,
        other => return Err(invalid(&format!("has unknown location '{other}'"))),
    };
    let style = ParamStyle::parse(node.text("style"), location)?;

    Ok(Param {
        name: name.to_string(),
        location,
        required: node.flag("required").unwrap_or(location == Location::Path),
        style,
        explode: node.flag("explode").unwrap_or(style.default_explode()),
        // OpenAPI 3.0.4, Parameter Object, `allowEmptyValue`: "This field is
        // valid only for `query` parameters".
        allow_empty_value: location == Location::Query && node.flag("allowEmptyValue").unwrap_or(false),
        content_type,
        schema,
    })
}

fn compile_request_body(document: &Document, body: &Node<'_>) -> Result<RequestBody, SpecError> {
    let mut content = Vec::new();
    if let Some(declared) = body.child("content") {
        let Some(entries) = declared.value.as_object() else {
            return Err(SpecError::Parse(format!("'content' at {} must be an object", declared.pointer)));
        };
        for media_type in entries.keys() {
            let name: Mime = media_type
                .parse()
                .map_err(|e| SpecError::Parse(format!("invalid request body media type '{media_type}': {e}")))?;
            let media = declared.child(media_type).expect("a key of `content`");
            let schema = media.child("schema").map(|schema| document.schema(&schema)).transpose()?;
            content.push(MediaType { name, schema, encoding: media.value.get("encoding").cloned() });
        }
    }
    Ok(RequestBody { required: body.flag("required").unwrap_or(false), content })
}
