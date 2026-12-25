//! The path prefixes a document's servers serve its paths at.

use std::collections::HashMap;

use serde_json::Value;

use super::error::SpecError;

/// How many paths one server URL may stand for, its variables' values
/// multiplied.
const MAX_URLS: usize = 1024;

/// The path prefixes at which a list of Server Objects serves the
/// document's paths, or `None` when the list is absent or empty (OpenAPI
/// 3.0.4: "If the `servers` field is not provided, or is an empty array,
/// the default value would be a Server Object with a `url` value of `/`";
/// on a Path Item or an Operation, the servers above apply).
///
/// A prefix is the path of a URL, without its trailing `/`: `""` for a URL
/// with no path, which serves at the root. A variable takes its `default`
/// and each value of its `enum`.
pub fn paths(servers: Option<&Value>) -> Result<Option<Vec<String>>, SpecError> {
    let Some(servers) = servers.and_then(Value::as_array).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let mut paths: Vec<String> = Vec::new();
    for server in servers {
        let url = server
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::Parse("server object has no 'url'".to_string()))?;
        for url in urls(url, server.get("variables"))? {
            let path = url_path(&url)?;
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    Ok(Some(paths))
}

/// Every URL a server URL template stands for. OpenAPI 3.0.4, Server
/// Variable Object: `default` is "REQUIRED. The default value to use for
/// substitution, which SHALL be sent if an alternate value is _not_
/// supplied", and `enum` is "An enumeration of string values to be used if
/// the substitution options are from a limited set". A variable without
/// `enum` takes its `default` only: the document says nothing of other
/// values a deployment would answer at.
fn urls(url: &str, variables: Option<&Value>) -> Result<Vec<String>, SpecError> {
    let mut values: HashMap<&str, Vec<&str>> = HashMap::new();
    for (name, variable) in variables.and_then(Value::as_object).into_iter().flatten() {
        let default = variable
            .get("default")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::Parse(format!("server variable '{name}' has no default")))?;
        let mut taken = vec![default];
        for value in variable.get("enum").and_then(Value::as_array).into_iter().flatten() {
            let value = value.as_str().ok_or_else(|| {
                SpecError::Parse(format!("server variable '{name}' has an enum value that is not a string"))
            })?;
            if !taken.contains(&value) {
                taken.push(value);
            }
        }
        values.insert(name, taken);
    }

    let mut urls = vec![String::new()];
    let mut rest = url;
    while let Some(open) = rest.find('{') {
        let close = rest[open..]
            .find('}')
            .map(|c| open + c)
            .ok_or_else(|| SpecError::Parse(format!("server url '{url}' has a '{{' that is not closed")))?;
        let name = &rest[open + 1..close];
        let taken = values.get(name).ok_or_else(|| {
            SpecError::Parse(format!("server url '{url}' names the variable '{name}', which it does not declare"))
        })?;
        let literal = &rest[..open];
        urls = urls.iter().flat_map(|u| taken.iter().map(move |v| format!("{u}{literal}{v}"))).collect();
        if urls.len() > MAX_URLS {
            return Err(SpecError::Parse(format!(
                "server url '{url}' stands for more than {MAX_URLS} URLs with its variables' values"
            )));
        }
        rest = &rest[close + 1..];
    }
    for u in &mut urls {
        u.push_str(rest);
    }
    Ok(urls)
}

/// The path of a server URL, without its trailing `/`. An absolute URL's
/// path follows its authority; a relative one ("MAY be relative, to
/// indicate that the host location is relative to the location where the
/// document containing the Server Object is being served") is taken from
/// the root, since the engine reads the document from a file and has no
/// location to resolve it against: `v1` and `./v1` are `/v1`.
fn url_path(url: &str) -> Result<String, SpecError> {
    let url = &url[..url.find(['?', '#']).unwrap_or(url.len())];
    let after_authority = |rest: &str| rest.find('/').map_or("", |i| &rest[i..]).to_string();
    let path = if let Some(i) = url.find("://") {
        after_authority(&url[i + 3..])
    } else if let Some(rest) = url.strip_prefix("//") {
        after_authority(rest)
    } else {
        let relative = url.trim_start_matches("./");
        if relative.starts_with('/') { relative.to_string() } else { format!("/{relative}") }
    };
    if path.split('/').any(|segment| segment == "..") {
        return Err(SpecError::Parse(format!(
            "server url '{url}' climbs with '..', which cannot be resolved without the document's location"
        )));
    }
    Ok(path.trim_end_matches('/').to_string())
}

/// The rest of `path` after the prefix `server`, when it starts with it at
/// a segment boundary.
pub fn below<'p>(server: &str, path: &'p str) -> Option<&'p str> {
    let rest = path.strip_prefix(server)?;
    (rest.is_empty() || rest.starts_with('/')).then_some(rest)
}
