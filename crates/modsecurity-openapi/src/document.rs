//! The OpenAPI document as JSON: its places, the references between them,
//! and the schemas compiled from it.

use jsonschema::{Draft, Registry};
use serde_json::{Value, json};

use super::error::SpecError;
use super::spec::CompiledSchema;

/// URI under which the document is registered with the schema engine, so
/// every `#/components/...` reference resolves against it.
const DOCUMENT_URI: &str = "urn:openapi-validator:spec";

/// The references followed one after the other before it is taken for a
/// cycle.
const MAX_REFERENCES: usize = 32;

/// A place in the document.
#[derive(Clone)]
pub struct Node<'d> {
    /// Where it is: a JSON pointer.
    pub pointer: String,
    pub value: &'d Value,
}

impl<'d> Node<'d> {
    pub fn child(&self, key: &str) -> Option<Node<'d>> {
        let value = self.value.get(key)?;
        Some(Node { pointer: format!("{}/{}", self.pointer, escape_pointer_token(key)), value })
    }

    /// The string under `key`.
    pub fn text(&self, key: &str) -> Option<&'d str> {
        self.value.get(key)?.as_str()
    }

    /// The boolean under `key`.
    pub fn flag(&self, key: &str) -> Option<bool> {
        self.value.get(key)?.as_bool()
    }
}

/// The document while it is compiled.
pub struct Document {
    pub root: Value,
    registry: Registry<'static>,
}

impl Document {
    pub fn new(root: Value) -> Result<Self, SpecError> {
        let refused = |e: jsonschema::ReferencingError| SpecError::SchemaCompile(e.to_string());
        let registry = Registry::new().add(DOCUMENT_URI, root.clone()).map_err(refused)?.prepare().map_err(refused)?;
        Ok(Document { root, registry })
    }

    /// The place itself.
    pub fn root(&self) -> Node<'_> {
        Node { pointer: String::new(), value: &self.root }
    }

    /// The place `node` refers to with its `$ref`s, or `node` when it has
    /// none.
    pub fn follow<'d>(&'d self, mut node: Node<'d>) -> Result<Node<'d>, SpecError> {
        for _ in 0..MAX_REFERENCES {
            let Some(reference) = node.text("$ref") else {
                return Ok(node);
            };
            let value =
                resolve(&self.root, reference).ok_or_else(|| SpecError::RefResolution(reference.to_string()))?;
            node = Node { pointer: reference.trim_start_matches('#').to_string(), value };
        }
        Err(SpecError::RefResolution(format!("reference chain too deep at {}", node.pointer)))
    }

    /// The schema at `node`, compiled.
    pub fn schema(&self, node: &Node<'_>) -> Result<CompiledSchema, SpecError> {
        let pointer = &node.pointer;
        let schema = json!({ "$ref": format!("{DOCUMENT_URI}#{}", fragment_encode(pointer)) });
        let validator = jsonschema::options()
            .with_draft(Draft::Draft202012)
            .with_keyword("format", super::format::keyword)
            .with_registry(&self.registry)
            .build(&schema)
            .map_err(|e| SpecError::SchemaCompile(format!("at {pointer}: {e}")))?;
        Ok(CompiledSchema { written: node.value.clone(), validator })
    }
}

/// `value`, or what its chain of `$ref`s ends at. A reference to nowhere
/// ends the chain, and so does a cycle.
pub fn follow_references<'d>(root: &'d Value, mut value: &'d Value) -> &'d Value {
    for _ in 0..MAX_REFERENCES {
        let reference = value.get("$ref").and_then(Value::as_str);
        match reference.and_then(|reference| resolve(root, reference)) {
            Some(target) => value = target,
            None => break,
        }
    }
    value
}

/// The value a local reference such as `#/components/schemas/Pet` names.
fn resolve<'d>(root: &'d Value, reference: &str) -> Option<&'d Value> {
    root.pointer(reference.strip_prefix('#')?)
}

/// Escape a key for use in a JSON pointer (RFC 6901).
fn escape_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Percent-encode a JSON pointer for use as a URI fragment (RFC 3986), so
/// characters such as `{` in path templates do not break the reference.
fn fragment_encode(pointer: &str) -> String {
    const KEEP: &[u8] = b"-._~!$&'()*+,;=:@/?";
    let mut out = String::with_capacity(pointer.len());
    for byte in pointer.bytes() {
        if byte.is_ascii_alphanumeric() || KEEP.contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chain_of_references() {
        let root = json!({"a": {"$ref": "#/b"}, "b": {"$ref": "#/c"}, "c": {"type": "integer"}, "d": {"$ref": "#/x"}});
        assert_eq!(follow_references(&root, &root["a"]), &json!({"type": "integer"}));
        assert_eq!(follow_references(&root, &root["d"]), &root["d"]);
    }

    #[test]
    fn a_cycle_of_references_ends() {
        let root = json!({"a": {"$ref": "#/b"}, "b": {"$ref": "#/a"}});
        follow_references(&root, &root["a"]);
        let document = Document::new(root.clone()).unwrap();
        let a = document.root().child("a").unwrap();
        assert!(matches!(document.follow(a), Err(SpecError::RefResolution(_))));
    }
}
