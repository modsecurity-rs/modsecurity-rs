//! Conversion of XML bodies into JSON, driven by the schema's `xml` objects
//! (name, attribute, wrapped, prefix, namespace), so the same JSON Schema
//! validator can check them.
//!
//! Elements and attributes that do not match any declared property are kept
//! under their literal names. That way `additionalProperties: false` and
//! `required` report mismatched names, prefixes or namespaces exactly as they
//! would for a JSON body.

use roxmltree::{Document, Node};
use serde_json::{Map, Value};

use super::error::{ErrorClass, Location, Violation};
use super::schema::Schema;

/// Deepest element nesting converted. Bounds recursion in [`convert`].
const MAX_DEPTH: usize = 64;

pub fn decode(raw: &[u8], schema: Schema<'_>) -> Result<Value, Vec<Violation>> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        vec![Violation::new(
            Location::Body,
            ErrorClass::InvalidEncoding,
            Some("invalid_utf8"),
            "",
            "XML body is not valid UTF-8",
        )]
    })?;
    // A body made of several top-level elements (a fragment) is accepted by
    // wrapping it in a synthetic root, which then plays the object's role.
    let wrapped;
    let mut is_fragment = false;
    let doc = match Document::parse(text) {
        Ok(doc) => doc,
        Err(error) => {
            wrapped = format!("<fragment>{text}</fragment>");
            match Document::parse(&wrapped) {
                Ok(doc) if doc.root_element().children().any(|c| c.is_element()) => {
                    is_fragment = true;
                    doc
                }
                _ => {
                    return Err(vec![invalid_xml("", format!("Failed to parse request body as XML: {error}"))]);
                }
            }
        }
    };

    let element = doc.root_element();

    if let (false, Some(xml)) = (is_fragment, schema.keyword("xml"))
        && !namespace_matches(element, xml)
    {
        return Err(vec![namespace_mismatch(
            "",
            format!("Root element '{}' does not match the declared XML namespace or prefix", element.tag_name().name()),
        )]);
    }

    let mut errors = Vec::new();
    let value = convert(element, schema, "", 0, &mut errors);
    if errors.is_empty() { Ok(value) } else { Err(errors) }
}

/// Convert an element according to its schema.
///
/// `path` is the instance location used in error reports. Elements whose
/// name matches a property but whose namespace or prefix does not are
/// reported into `errors`, since keeping them under the literal name would
/// let them satisfy the property they failed to match.
fn convert(node: Node, schema: Schema<'_>, path: &str, depth: usize, errors: &mut Vec<Violation>) -> Value {
    if depth > MAX_DEPTH {
        errors.push(invalid_xml(path, format!("XML nesting deeper than {MAX_DEPTH} levels")));
        return Value::Null;
    }
    let has_structure = node.attributes().len() > 0 || node.children().any(|c| c.is_element());

    let types = schema.types();
    if schema.is_object() || (types.is_empty() && has_structure) {
        convert_object(node, schema, path, depth, errors)
    } else if has_structure {
        // The element of a scalar holds text only. OpenAPI's XML Object
        // maps a primitive property to an element's text (or an attribute)
        // and says nothing of what else the element holds; a backend may
        // read it, so it is refused. (It was dropped.)
        let expected = types.iter().find(|t| **t != "null").unwrap_or(&types[0]);
        errors.push(Violation::new(
            Location::Body,
            ErrorClass::InvalidType,
            Some(&format!("expected:{expected}")),
            path,
            format!(
                "Element '{}' has child elements or attributes where its schema expects the type {expected}",
                node.tag_name().name()
            ),
        ));
        Value::Null
    } else {
        schema.value_of(&text_of(node))
    }
}

/// An element that holds child elements (an object, a wrapped array) holds
/// no text besides whitespace: it would be dropped, and a backend may read
/// it.
fn refuse_mixed_content(node: Node, path: &str, errors: &mut Vec<Violation>) {
    if node.children().any(|c| c.is_text() && c.text().is_some_and(|t| !t.trim().is_empty())) {
        errors.push(invalid_xml(
            path,
            format!("Element '{}' has text where its schema expects child elements", node.tag_name().name()),
        ));
    }
}

/// How a property is expected to appear in XML.
struct Mapping<'d> {
    property: &'d str,
    /// The name of its element or attribute.
    name: &'d str,
    attribute: bool,
    wrapped: bool,
    schema: Schema<'d>,
    xml: Option<&'d Value>,
}

fn mappings(schema: Schema<'_>) -> Vec<Mapping<'_>> {
    let properties = schema.properties().into_iter().flatten();
    properties
        .map(|(property, _)| {
            let schema = schema.property(property);
            let xml = schema.keyword("xml");
            let flag = |key: &str| xml.and_then(|x| x.get(key)).and_then(Value::as_bool).unwrap_or(false);
            Mapping {
                property,
                name: xml.and_then(|x| x.get("name")).and_then(Value::as_str).unwrap_or(property),
                attribute: flag("attribute"),
                wrapped: flag("wrapped"),
                schema,
                xml,
            }
        })
        .collect()
}

fn convert_object(node: Node, schema: Schema<'_>, path: &str, depth: usize, errors: &mut Vec<Violation>) -> Value {
    refuse_mixed_content(node, path, errors);
    let mappings = mappings(schema);
    let mut object = Map::new();

    for attr in node.attributes() {
        let mapping = mappings.iter().find(|m| {
            m.attribute && m.name == attr.name() && m.xml.is_none_or(|x| attribute_namespace_matches(attr, x))
        });
        match mapping {
            Some(m) => {
                object.insert(m.property.to_string(), m.schema.value_of(attr.value()));
            }
            None => {
                object.insert(attr.name().to_string(), Value::String(attr.value().to_string()));
            }
        }
    }

    for child in node.children().filter(|c| c.is_element()) {
        let local_name = child.tag_name().name();
        let by_name: Vec<&Mapping> = mappings.iter().filter(|m| !m.attribute && m.name == local_name).collect();
        let mapping = by_name.iter().find(|m| m.xml.is_none_or(|x| namespace_matches(child, x))).copied();

        match mapping {
            Some(m) if m.schema.is_array() => {
                let child_path = format!("{path}/{}", m.property);
                if m.wrapped {
                    let value = convert_wrapped_array(child, m, &child_path, depth + 1, errors);
                    object.insert(m.property.to_string(), value);
                } else {
                    let index = object.get(m.property).and_then(Value::as_array).map_or(0, Vec::len);
                    let item_path = format!("{child_path}/{index}");
                    let value = convert(child, m.schema.items(), &item_path, depth + 1, errors);
                    push(&mut object, m.property, value, true);
                }
            }
            Some(m) => {
                let child_path = format!("{path}/{}", m.property);
                let value = convert(child, m.schema, &child_path, depth + 1, errors);
                push(&mut object, m.property, value, false);
            }
            None => {
                if let Some(m) = by_name.first() {
                    errors.push(namespace_mismatch(
                        &format!("{path}/{}", m.property),
                        format!(
                            "Element '{local_name}' does not match the XML namespace or prefix declared for property '{}'",
                            m.property
                        ),
                    ));
                }
                let child_path = format!("{path}/{local_name}");
                let value = convert(child, schema.undeclared(), &child_path, depth + 1, errors);
                push(&mut object, local_name, value, false);
            }
        }
    }

    Value::Object(object)
}

/// A `wrapped` array: the element holds one child element per item, each
/// named after the items schema (`xml.name`) or the property.
fn convert_wrapped_array(
    wrapper: Node,
    array: &Mapping<'_>,
    path: &str,
    depth: usize,
    errors: &mut Vec<Violation>,
) -> Value {
    let items_schema = array.schema.items();
    let items_xml = items_schema.keyword("xml");
    let item_name = items_xml.and_then(|x| x.get("name")).and_then(Value::as_str).unwrap_or(array.property);

    let children: Vec<Node> = wrapper.children().filter(|c| c.is_element()).collect();
    let all_match =
        children.iter().all(|c| c.tag_name().name() == item_name && items_xml.is_none_or(|x| namespace_matches(*c, x)));

    if !all_match {
        // Mismatched item names: expose the wrapper's real shape so the
        // array type check fails with a clear error.
        return convert_object(wrapper, items_schema.undeclared(), path, depth, errors);
    }
    refuse_mixed_content(wrapper, path, errors);

    Value::Array(
        children
            .into_iter()
            .enumerate()
            .map(|(i, c)| convert(c, items_schema, &format!("{path}/{i}"), depth + 1, errors))
            .collect(),
    )
}

/// Insert a child value, turning repeated elements into an array.
fn push(object: &mut Map<String, Value>, key: &str, value: Value, force_array: bool) {
    match object.get_mut(key) {
        Some(Value::Array(items)) => items.push(value),
        Some(existing) => {
            let first = std::mem::take(existing);
            *existing = Value::Array(vec![first, value]);
        }
        None => {
            object.insert(key.to_string(), if force_array { Value::Array(vec![value]) } else { value });
        }
    }
}

/// Text content of an element, ignoring surrounding whitespace.
fn text_of(node: Node) -> String {
    node.children().filter_map(|c| c.text()).collect::<String>().trim().to_string()
}

/// Check an element against the `prefix` and `namespace` of an `xml` object.
/// Only the declared aspects are compared.
fn namespace_matches(node: Node, xml: &Value) -> bool {
    let ns = node.tag_name().namespace();
    if let Some(expected_ns) = xml.get("namespace").and_then(Value::as_str)
        && ns != Some(expected_ns)
    {
        return false;
    }
    if let Some(expected_prefix) = xml.get("prefix").and_then(Value::as_str)
        && ns.and_then(|uri| node.lookup_prefix(uri)) != Some(expected_prefix)
    {
        return false;
    }
    true
}

fn attribute_namespace_matches(attr: roxmltree::Attribute, xml: &Value) -> bool {
    xml.get("namespace").and_then(Value::as_str).is_none_or(|expected_ns| attr.namespace() == Some(expected_ns))
}

fn invalid_xml(target: &str, message: String) -> Violation {
    Violation::new(Location::Body, ErrorClass::InvalidSyntax, Some("invalid_xml"), target, message)
}

fn namespace_mismatch(target: &str, message: String) -> Violation {
    Violation::new(Location::Body, ErrorClass::ConstraintViolation, Some("xml_namespace"), target, message)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn to_json(xml: &str, schema: Value) -> Value {
        let doc = Document::parse(xml).unwrap();
        let mut errors = Vec::new();
        let v = convert(doc.root_element(), Schema::new(&Value::Null, Some(&schema)), "body", 0, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        v
    }

    #[test]
    fn excessive_nesting_is_rejected() {
        let depth = MAX_DEPTH + 2;
        let xml = format!("{}x{}", "<a>".repeat(depth), "</a>".repeat(depth));
        let errors = decode(xml.as_bytes(), Schema::new(&Value::Null, None)).unwrap_err();
        assert_eq!(errors[0].class, ErrorClass::InvalidSyntax);
    }

    #[test]
    fn elements_attributes_and_coercion() {
        let v = to_json(
            r#"<Cat id="7"><name>Tom</name><age>3</age></Cat>"#,
            json!({"type": "object", "properties": {
                "id": {"type": "integer", "xml": {"attribute": true}},
                "name": {"type": "string"}, "age": {"type": "integer"}
            }}),
        );
        assert_eq!(v, json!({"id": 7, "name": "Tom", "age": 3}));
    }

    #[test]
    fn wrapped_and_unwrapped_arrays() {
        let v = to_json(
            "<R><pets><pet>a</pet><pet>b</pet></pets><tags>x</tags><tags>y</tags></R>",
            json!({"type": "object", "properties": {
                "pets": {"type": "array", "xml": {"wrapped": true}, "items": {"type": "string", "xml": {"name": "pet"}}},
                "tags": {"type": "array", "items": {"type": "string"}}
            }}),
        );
        assert_eq!(v, json!({"pets": ["a", "b"], "tags": ["x", "y"]}));
    }

    /// What a scalar's element holds besides text, and text beside the
    /// child elements of an object or a wrapped array, is refused (both
    /// were dropped).
    #[test]
    fn nothing_is_dropped() {
        let schema = json!({"type": "object", "properties": {
            "name": {"type": "string"},
            "tags": {"type": "array", "xml": {"wrapped": true}, "items": {"type": "string", "xml": {"name": "tag"}}}
        }});
        let errors = |xml: &str| {
            let doc = Document::parse(xml).unwrap();
            let mut errors = Vec::new();
            convert(doc.root_element(), Schema::new(&Value::Null, Some(&schema)), "", 0, &mut errors);
            errors
        };
        assert!(errors("<P>\n <name>Tom</name>\n <tags><tag>a</tag> </tags>\n</P>").is_empty());
        let e = errors("<P><name>Tom<b>x</b></name></P>");
        assert_eq!(
            (e[0].class, e[0].detail.as_deref(), e[0].target.as_str()),
            (ErrorClass::InvalidType, Some("expected:string"), "/name")
        );
        assert_eq!(errors(r#"<P><name role="admin">Tom</name></P>"#)[0].class, ErrorClass::InvalidType);
        assert_eq!(errors("<P>evil<name>Tom</name></P>")[0].detail.as_deref(), Some("invalid_xml"));
        assert_eq!(errors("<P><tags>evil<tag>a</tag></tags></P>")[0].detail.as_deref(), Some("invalid_xml"));
    }

    #[test]
    fn unknown_elements_are_kept_literally() {
        let v = to_json("<R><other>1</other></R>", json!({"type": "object", "properties": {}}));
        assert_eq!(v, json!({"other": 1}));
    }
}
