//! Validation of HTTP requests against an OpenAPI 3.0.x or 3.1.x document.
//!
//! Standalone: no dependency on the engine or the rest of the workspace.
//!
//! A [`CompiledSpec`] is built once from the document. Per request,
//! [`CompiledSpec::match_operation`] finds the operation, then
//! [`MatchedOperation::validate_parameters`] checks the path, query, header
//! and cookie parameters and [`MatchedOperation::validate_body`] checks the
//! `Content-Type` and body. The two steps are separate because a proxy sees
//! the headers before the body. [`validate_request`] runs all of them.

#![forbid(unsafe_code)]

mod body;
mod brackets;
mod compile;
mod content_type;
mod dialect;
mod document;
mod error;
mod form;
mod format;
mod params;
mod path;
mod router;
mod schema;
mod servers;
mod spec;
mod template;
#[cfg(test)]
mod tests;
mod value;
mod xml;
mod yaml;

pub use error::{ErrorClass, Location, SpecError, Unmatched, ValidationResult, Violation};
pub use spec::CompiledSpec;
use spec::{Miss, Operation};

/// The outcome of looking up a request's operation.
pub enum Match<'s> {
    Operation(MatchedOperation<'s>),
    Unmatched(Unmatched),
    /// A request path that backends read in different ways, so that it
    /// cannot be given one operation: it is refused, whether or not
    /// unmatched requests are let through.
    Refused(Violation),
}

/// An operation matched to a request path, ready to validate the request.
pub struct MatchedOperation<'s> {
    spec: &'s CompiledSpec,
    /// The OpenAPI path template that matched.
    pub template: &'s str,
    /// Path parameters captured from the request path, in template order.
    /// A `/` inside a value stays encoded as `%2F`.
    path_params: Vec<(&'s str, String)>,
    operation: &'s Operation,
}

impl CompiledSpec {
    /// Find the operation for `method` and `path`. `path` is the request
    /// path as sent, percent-encoded and without the query string; each
    /// segment is decoded before matching.
    ///
    /// A path with a `#`, a dot segment (`.` or `..`, also
    /// percent-encoded) or an empty segment (`//`; a trailing `/` is
    /// ignored) is [`Match::Refused`]. OpenAPI matches a request's path
    /// against the templates and says nothing of these; but a backend
    /// that resolves dot segments (RFC 3986, 5.2.4) or merges slashes
    /// serves `/files/../admin` as `/admin`, while one that does not sees
    /// `..` as the value of a parameter, and a `#` cannot be in a request
    /// target at all (RFC 9112, 3.2). (`/files/../admin` was the operation
    /// `/files/{a}/{b}`.)
    pub fn match_operation(&self, method: &str, path: &str) -> Match<'_> {
        if let Some(refused) = path::refusal(path) {
            return Match::Refused(refused);
        }
        match self.find(method, &path::decode(path)) {
            Ok(found) => Match::Operation(MatchedOperation {
                spec: self,
                template: found.template,
                path_params: found.params.into_iter().map(|(name, value)| (name, value.to_string())).collect(),
                operation: found.operation,
            }),
            Err(Miss::Unmatched(unmatched)) => Match::Unmatched(unmatched),
            Err(Miss::Ambiguous) => Match::Refused(Violation::new(
                Location::Path,
                ErrorClass::InvalidEncoding,
                Some("ambiguous_path"),
                "",
                "The request path matches more than one path template, or one in more than one way",
            )),
        }
    }
}

impl MatchedOperation<'_> {
    /// Check the path, query, header and cookie parameters. Header names are
    /// matched case-insensitively; cookies are read from `Cookie` headers.
    pub fn validate_parameters(&self, query: Option<&str>, headers: &[(String, String)]) -> Vec<Violation> {
        let document = &self.spec.document;
        let op = self.operation;
        let mut violations = Vec::new();

        // A `#` cannot be in a request target (RFC 9112, 3.2). Backends
        // differ on what follows it in a query string: the end of the
        // query, or part of a value.
        if query.is_some_and(|q| q.contains('#')) {
            violations.push(Violation::new(
                Location::Query,
                ErrorClass::InvalidEncoding,
                Some("fragment"),
                "",
                "The query string has a '#'",
            ));
        }

        params::validate_path(&self.path_params, &op.path_params, document, &mut violations);
        let query = query.map(params::parse_query_string).unwrap_or_default();
        params::validate_pairs(&query, &op.query_params, document, &mut violations);
        params::validate_headers(headers, &op.header_params, document, &mut violations);
        params::validate_pairs(&params::cookies(headers), &op.cookie_params, document, &mut violations);

        violations
    }

    /// Query parameter names in `query` that the operation does not declare.
    pub fn undeclared_query_parameters(&self, query: &str) -> Vec<String> {
        let document = &self.spec.document;
        let mut seen = std::collections::HashSet::new();
        params::parse_query_string(query)
            .into_iter()
            .map(|(key, _)| key)
            .filter(|key| !self.operation.query_params.iter().any(|p| params::query_key_belongs_to(key, p, document)))
            .filter(|key| seen.insert(key.clone()))
            .collect()
    }

    /// Check the `Content-Type` and the body against the operation's
    /// request body. `body` is `None` when the request has none.
    ///
    /// An operation without a request body refuses a body: OpenAPI does
    /// not say what it means, and a backend may well read it. (It was
    /// accepted unchecked.)
    pub fn validate_body(&self, content_type: Option<&str>, body: Option<&[u8]>) -> Vec<Violation> {
        match &self.operation.request_body {
            Some(declared) => body::validate(content_type, body, declared, &self.spec.document),
            None if body.is_none_or(<[u8]>::is_empty) => Vec::new(),
            None => vec![Violation::new(
                Location::Body,
                ErrorClass::ConstraintViolation,
                Some("unexpected_body"),
                "",
                "The request has a body, and its operation declares none",
            )],
        }
    }
}

/// A whole request, for validating in one step.
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a [(String, String)],
    pub body: Option<&'a [u8]>,
}

pub fn validate_request(spec: &CompiledSpec, request: &Request<'_>) -> ValidationResult {
    let operation = match spec.match_operation(request.method, request.path) {
        Match::Operation(operation) => operation,
        Match::Unmatched(unmatched) => return ValidationResult::Unmatched(unmatched),
        Match::Refused(violation) => return ValidationResult::Invalid(vec![violation]),
    };
    let content_type = header(request.headers, "content-type");
    let mut violations = operation.validate_parameters(request.query, request.headers);
    violations.extend(operation.validate_body(content_type, request.body));
    if violations.is_empty() { ValidationResult::Valid } else { ValidationResult::Invalid(violations) }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}
