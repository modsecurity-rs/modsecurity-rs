//! The `TX` variables. They belong to one transaction (see the crate for how
//! they differ from the persistent collections). Names compare without case.

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::{KeyExclusions, is_selected};
use modsecurity_native::regex::Regex;
use modsecurity_types::variable_value::VariableValue;

/// The variables, by their name in lower case. Each is as a rule sees it:
/// `TX:name`, with the name as it was first written, and the value. A rule
/// that reads it shares it.
#[derive(Default)]
pub struct TxVariables(BTreeMap<Vec<u8>, VariableValue>);

/// `name` in lower case. Most names are written so, and are not copied.
fn lowercased(name: &[u8]) -> Cow<'_, [u8]> {
    if name.iter().any(u8::is_ascii_uppercase) { Cow::Owned(name.to_ascii_lowercase()) } else { Cow::Borrowed(name) }
}

impl TxVariables {
    /// The variable `key`, in any case.
    fn find(&self, key: &[u8]) -> Option<&VariableValue> {
        self.0.get(&*lowercased(key))
    }

    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.find(key).map(VariableValue::value)
    }

    /// Sets the value of `key`, the only one it has. A key that is there
    /// already, in any case, keeps its spelling.
    pub fn set(&mut self, key: &[u8], value: &[u8]) {
        let name = lowercased(key);
        match self.0.get_mut(&*name) {
            Some(variable) => variable.set_value(value),
            None => {
                self.0.insert(name.into_owned(), VariableValue::with_collection(b"TX", key, value));
            }
        }
    }

    pub fn remove(&mut self, key: &[u8]) {
        self.0.remove(&*lowercased(key));
    }

    /// Appends the value of `key` to `out`, unless `exclusions` excludes
    /// it. It has the spelling asked for ([`Self::resolve_names`] gives the
    /// stored one).
    pub fn resolve(&self, key: &[u8], out: &mut Vec<VariableValue>, exclusions: &KeyExclusions) {
        if !exclusions.excludes(key)
            && let Some(variable) = self.find(key)
        {
            // The stored variable is shared when it is spelled as asked.
            out.push(if variable.key() == key {
                variable.clone()
            } else {
                VariableValue::with_collection(b"TX", key, variable.value())
            });
        }
    }

    /// Appends the variables whose name matches `regex` (all of them
    /// without one) and `exclusions` does not exclude to `out`, in the order
    /// of their names.
    pub fn resolve_names(&self, regex: Option<&Regex>, out: &mut Vec<VariableValue>, exclusions: &KeyExclusions) {
        out.extend(self.0.values().filter(|v| is_selected(v.key(), regex, exclusions)).cloned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_binary_and_case_insensitive_values() {
        let mut tx = TxVariables::default();
        assert_eq!(tx.get(b"name"), None);
        tx.set(b"Name", b"\xff\0value");
        assert_eq!(tx.get(b"NAME"), Some(&b"\xff\0value"[..]));
        tx.set(b"name", b"");
        assert_eq!(tx.get(b"NAME"), Some(&b""[..]));
        let mut out = Vec::new();
        tx.resolve_names(None, &mut out, &KeyExclusions::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].key_with_collection(), b"TX:Name");
        tx.remove(b"nAmE");
        assert_eq!(tx.get(b"Name"), None);
        tx.set(b"", b"empty key");
        assert_eq!(tx.get(b""), Some(&b"empty key"[..]));
    }

    /// The whole collection and a regular expression visit the variables
    /// in the order of their names, whatever order they were set in and
    /// however they were written.
    #[test]
    fn visited_in_the_order_of_the_names() {
        let mut tx = TxVariables::default();
        for name in [&b"score"[..], b"Beta", b"alpha", b"0", b"SCORE", b"gamma"] {
            tx.set(name, name);
        }
        tx.remove(b"GAMMA");
        let names = |out: Vec<VariableValue>| {
            out.iter().map(|v| String::from_utf8_lossy(v.key_with_collection()).into_owned()).collect::<Vec<_>>()
        };
        let mut all = Vec::new();
        tx.resolve_names(None, &mut all, &KeyExclusions::default());
        assert_eq!(names(all), ["TX:0", "TX:alpha", "TX:Beta", "TX:score"]);
        assert_eq!(tx.get(b"Score"), Some(&b"SCORE"[..]));
        let mut some = Vec::new();
        tx.resolve_names(Some(&Regex::new("(?i)^[ab]").unwrap()), &mut some, &KeyExclusions::default());
        assert_eq!(names(some), ["TX:alpha", "TX:Beta"]);
    }
}
