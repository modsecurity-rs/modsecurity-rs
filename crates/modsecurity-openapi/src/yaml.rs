//! Reading an OpenAPI document written in YAML into JSON.
//!
//! OpenAPI 3.0.4 (and 3.1.1), Format: "Keys used in YAML maps MUST be
//! limited to a scalar string, as defined by the YAML Failsafe schema
//! ruleset", so a key is its text (`200:` is `"200"`, `0x1F:` is `"0x1F"`);
//! and "Tags MUST be limited to those allowed by YAML's JSON schema
//! ruleset", so a tag is a load error. So are a key twice in a map, which
//! one reader would take first and another last, and a number JSON cannot
//! hold (`.inf`, `.nan`).
//!
//! Merge keys (`<<: *base`) are applied. They are YAML 1.1, and OpenAPI
//! recommends YAML 1.2, where `<<` is an ordinary key; but a document that
//! uses them means the merge, and as an ordinary key the merged
//! constraints would be lost without a word.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, EnumAccess, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::error::SpecError;

/// Parse a YAML document into JSON, as the module says.
pub fn parse(text: &str) -> Result<Value, SpecError> {
    let Json(mut value) = serde_yaml::from_str(text).map_err(|e| SpecError::Parse(e.to_string()))?;
    apply_merge_keys(&mut value)?;
    Ok(value)
}

/// A JSON value read from YAML.
struct Json(Value);

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor).map(Json)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a value JSON can hold")
    }

    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }

    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(Value::from(n))
    }

    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(Value::from(n))
    }

    fn visit_f64<E: de::Error>(self, n: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(n)
            .map(Value::Number)
            .ok_or_else(|| E::custom(format!("the number {n} has no JSON form")))
    }

    fn visit_str<E>(self, s: &str) -> Result<Value, E> {
        Ok(Value::String(s.to_string()))
    }

    fn visit_string<E>(self, s: String) -> Result<Value, E> {
        Ok(Value::String(s))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Json(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        // A key is read as a string, which serde_yaml gives as written.
        while let Some(key) = map.next_key::<String>()? {
            let Json(value) = map.next_value()?;
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("the key '{key}' is in a map twice")));
            }
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }

    /// serde_yaml gives a tagged value as an enum.
    fn visit_enum<A: EnumAccess<'de>>(self, _: A) -> Result<Value, A::Error> {
        Err(de::Error::custom("a tag is not one of YAML's JSON schema ruleset"))
    }
}

/// Apply the merge keys: the entries of the map (or maps) under `<<` are
/// added to the map that has it, which keeps its own entries, and an
/// earlier map of a list wins over a later one.
fn apply_merge_keys(value: &mut Value) -> Result<(), SpecError> {
    match value {
        Value::Array(items) => items.iter_mut().try_for_each(apply_merge_keys),
        Value::Object(map) => {
            map.values_mut().try_for_each(apply_merge_keys)?;
            let Some(merged) = map.remove("<<") else { return Ok(()) };
            let sources = match merged {
                Value::Object(source) => vec![source],
                Value::Array(items) => items
                    .into_iter()
                    .map(|item| match item {
                        Value::Object(source) => Ok(source),
                        _ => Err(SpecError::Parse("a YAML merge key must name maps".to_string())),
                    })
                    .collect::<Result<_, _>>()?,
                _ => return Err(SpecError::Parse("a YAML merge key must name a map".to_string())),
            };
            for (key, value) in sources.into_iter().flatten() {
                map.entry(key).or_insert(value);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
