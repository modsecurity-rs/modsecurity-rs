//! A compiled document: its operations, and the one a request is for.

use std::collections::HashMap;

use jsonschema::Validator;
use mime::Mime;
use serde_json::Value;

use super::content_type::media_type_matches;
use super::error::{Location, SpecError, Unmatched, Violation};
use super::router::{Ambiguous, PathParams, Router};
use super::{path, servers};

/// An OpenAPI document, compiled for validating requests.
pub struct CompiledSpec {
    /// The path prefixes of the servers of every operation, each once,
    /// longest first (`""`, the root, last). A request path is matched
    /// under each prefix it starts with, in turn.
    pub(crate) servers: Vec<String>,
    pub(crate) routes: Vec<Route>,
    /// From a path (after its server prefix) to an index in `routes`.
    pub(crate) router: Router,
    /// The document after dialect rewrites, which the references of the
    /// schemas are followed in when a request is read.
    pub(crate) document: Value,
}

impl std::fmt::Debug for CompiledSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledSpec").field("servers", &self.servers).finish_non_exhaustive()
    }
}

/// The operations of a path template.
pub struct Route {
    /// As the document writes it, e.g. `/users/{id}`.
    pub template: String,
    /// By HTTP method, in uppercase.
    pub operations: HashMap<String, Operation>,
}

pub struct Operation {
    pub path_params: Vec<Param>,
    pub query_params: Vec<Param>,
    pub header_params: Vec<Param>,
    pub cookie_params: Vec<Param>,
    pub request_body: Option<RequestBody>,
    /// The path prefixes of the servers the operation is served at (see
    /// [`servers::paths`]): the operation's `servers`, or else its Path
    /// Item's, or else the document's (3.0.4: each "will be overridden"
    /// by the one below it).
    pub servers: Vec<String>,
}

/// OpenAPI parameter serialization style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamStyle {
    Form,
    Simple,
    Label,
    Matrix,
    SpaceDelimited,
    PipeDelimited,
    DeepObject,
}

impl ParamStyle {
    /// OpenAPI 3.0.4, Parameter Object, `explode`: "When style is "form",
    /// the default value is true. For all other styles, the default value
    /// is false."
    pub fn default_explode(self) -> bool {
        self == Self::Form
    }

    pub fn parse(name: Option<&str>, location: Location) -> Result<Self, SpecError> {
        Ok(match name {
            None => match location {
                Location::Query | Location::Cookie => Self::Form,
                _ => Self::Simple,
            },
            Some("form") => Self::Form,
            Some("simple") => Self::Simple,
            Some("label") => Self::Label,
            Some("matrix") => Self::Matrix,
            Some("spaceDelimited") => Self::SpaceDelimited,
            Some("pipeDelimited") => Self::PipeDelimited,
            Some("deepObject") => Self::DeepObject,
            Some(other) => {
                return Err(SpecError::Parse(format!("unknown parameter style '{other}'")));
            }
        })
    }
}

pub struct Param {
    pub name: String,
    /// Any but the body.
    pub location: Location,
    pub required: bool,
    pub style: ParamStyle,
    /// The `explode` flag, or its default for the style when the document
    /// omits it ([`ParamStyle::default_explode`]).
    pub explode: bool,
    /// `allowEmptyValue`, which only a query parameter has: an empty value
    /// is the parameter not sent.
    pub allow_empty_value: bool,
    /// The media type of `content`, when the parameter has one instead of
    /// `schema`: its value is a document of that type (JSON, or else
    /// text), not a serialization by `style`.
    pub content_type: Option<Mime>,
    pub schema: Option<CompiledSchema>,
}

pub struct RequestBody {
    pub required: bool,
    /// The media types the body may have.
    pub content: Vec<MediaType>,
}

pub struct MediaType {
    /// As the document declares it, e.g. `application/json` or
    /// `application/*`.
    pub name: Mime,
    pub schema: Option<CompiledSchema>,
    /// The media type's `encoding` object, if any (form bodies only).
    pub encoding: Option<Value>,
}

/// A schema, in the two forms a request needs it in.
pub struct CompiledSchema {
    /// As the document writes it (it may be a `$ref`): what text is read
    /// by ([`Schema`](super::schema::Schema)).
    pub written: Value,
    /// What the value read is checked with.
    pub validator: Validator,
}

impl RequestBody {
    /// Find the most specific declared media type that accepts `actual`:
    /// an exact type before `type/*` before `*/*`. The comparison is
    /// case-insensitive.
    pub fn find_media_type(&self, actual: &Mime) -> Option<&MediaType> {
        self.content.iter().filter(|m| media_type_matches(&m.name, actual)).max_by_key(|m| {
            let star = |name: mime::Name<'_>| name == mime::STAR;
            match (star(m.name.type_()), star(m.name.subtype())) {
                (false, false) => 2,
                (false, true) => 1,
                _ => 0,
            }
        })
    }
}

/// Why [`CompiledSpec::find`] found no operation.
#[derive(Debug, PartialEq)]
pub enum Miss {
    Unmatched(Unmatched),
    /// Two templates match the path, or one more than one way.
    Ambiguous,
}

impl From<Ambiguous> for Miss {
    fn from(_: Ambiguous) -> Self {
        Self::Ambiguous
    }
}

/// The operation a request path and method matched.
pub struct Found<'s, 'p> {
    /// The path template that matched.
    pub template: &'s str,
    pub params: PathParams<'s, 'p>,
    pub operation: &'s Operation,
}

impl Route {
    /// The operation for an HTTP method on this route.
    ///
    /// A HEAD request falls back to the GET operation when the document
    /// does not declare HEAD, since servers answer HEAD from the GET
    /// handler.
    fn operation(&self, method: &str) -> Option<&Operation> {
        let method = method.to_ascii_uppercase();
        let get = || (method == "HEAD").then(|| self.operations.get("GET")).flatten();
        self.operations.get(&method).or_else(get)
    }
}

impl CompiledSpec {
    /// Parse an OpenAPI 3.0.x or 3.1.x document from JSON text and compile it.
    pub fn from_json(json: &str) -> Result<Self, SpecError> {
        let document = super::value::from_str(json).map_err(|e| SpecError::Parse(e.to_string()))?;
        super::compile::compile(document)
    }

    /// Parse an OpenAPI 3.0.x or 3.1.x document from YAML text and compile it.
    /// How the YAML is read: [`super::yaml::parse`].
    pub fn from_yaml(yaml: &str) -> Result<Self, SpecError> {
        super::compile::compile(super::yaml::parse(yaml)?)
    }

    /// Find the route and the operation of a request.
    ///
    /// The path must already be percent-decoded and must not contain the
    /// query string. It is matched under each server prefix it starts with,
    /// longest first, and the first operation for `method` served at that
    /// prefix is the request's. A trailing slash is ignored, so `/users/`
    /// matches `/users`.
    ///
    /// A concrete path (no parameter) wins over templates (3.0.4: "concrete
    /// (non-templated) paths would be matched before their templated
    /// counterparts"). A path that two templates match, or one template
    /// more than one way, is [`Miss::Ambiguous`] ("In case of ambiguous
    /// matching, it's up to the tooling to decide which one to use").
    pub(crate) fn find<'s, 'p>(&'s self, method: &str, request_path: &'p str) -> Result<Found<'s, 'p>, Miss> {
        let mut unmatched = Unmatched::Path;
        for server in &self.servers {
            let Some(rest) = servers::below(server, request_path) else { continue };
            let Some((route, params)) = self.router.find(path::without_trailing_slash(rest))? else { continue };
            let route = &self.routes[route];
            let served = |op: &Operation| op.servers.contains(server);
            if let Some(operation) = route.operation(method)
                && served(operation)
            {
                return Ok(Found { template: &route.template, params, operation });
            }
            let mut allowed: Vec<String> =
                route.operations.iter().filter(|(_, op)| served(op)).map(|(method, _)| method.clone()).collect();
            if !allowed.is_empty() && unmatched == Unmatched::Path {
                allowed.sort_unstable();
                unmatched = Unmatched::Method { allowed };
            }
        }
        Err(Miss::Unmatched(unmatched))
    }
}

impl CompiledSchema {
    /// What the schema finds wrong with `value`, which `location` held. The
    /// target of a violation is in the value, as a JSON pointer.
    pub fn violations(&self, value: &Value, location: Location) -> Vec<Violation> {
        let violation =
            |e: jsonschema::ValidationError<'_>| Violation::schema(location, &e.instance_path().to_string(), &e);
        self.validator.iter_errors(value).map(violation).collect()
    }
}
