//! What a verified token says.

use serde_json::{Map, Value};

use crate::Rejected;
use crate::token::json_object;

/// The claims of a token whose signature was verified.
#[derive(Debug, Clone, PartialEq)]
pub struct Claims(Map<String, Value>);

impl Claims {
    /// The claims in the payload `payload` of a token.
    pub(crate) fn read(payload: &[u8]) -> Result<Claims, Rejected> {
        json_object(payload).map(Claims)
    }

    /// The claims as JSON.
    pub fn json(&self) -> &Map<String, Value> {
        &self.0
    }

    /// The claims as names and texts, in no particular order. A claim in an
    /// object is named with its path (`realm_access.roles`), and each entry
    /// of a list is a value of the claim. A string is its text, a number
    /// and a boolean as JSON writes them, `null` is empty. An empty list or
    /// object has no value.
    pub fn values(&self) -> Vec<(String, String)> {
        let mut values = Vec::new();
        for (name, value) in &self.0 {
            collect(name, value, &mut values);
        }
        values
    }

    /// The claim `name`, when it is a string.
    pub(crate) fn text(&self, name: &str) -> Option<&str> {
        self.0.get(name)?.as_str()
    }

    /// Who the token is for (`aud`): a string or a list of them.
    pub(crate) fn audiences(&self) -> impl Iterator<Item = &str> {
        let audiences = match self.0.get("aud") {
            Some(Value::Array(list)) => list.as_slice(),
            Some(one) => std::slice::from_ref(one),
            None => &[],
        };
        audiences.iter().filter_map(Value::as_str)
    }

    /// The time in the claim `name`, in seconds since 1970, which may have
    /// decimals. One that is not a number refuses the token: it cannot be
    /// taken for a token without the claim.
    pub(crate) fn time(&self, name: &str) -> Result<Option<f64>, Rejected> {
        match self.0.get(name) {
            None => Ok(None),
            Some(time) => match time.as_f64() {
                Some(time) => Ok(Some(time)),
                None => Err(Rejected::Malformed("one of its times is not a number")),
            },
        }
    }
}

fn collect(name: &str, value: &Value, values: &mut Vec<(String, String)>) {
    let text = match value {
        Value::Object(members) => {
            for (member, value) in members {
                collect(&format!("{name}.{member}"), value, values);
            }
            return;
        }
        Value::Array(entries) => {
            for entry in entries {
                collect(name, entry, values);
            }
            return;
        }
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        Value::Bool(_) | Value::Number(_) => value.to_string(),
    };
    values.push((name.to_string(), text));
}
