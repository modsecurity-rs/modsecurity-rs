//! Variables that are set by name, one value each. Names compare without
//! case. Reading them takes no lock, cannot fail, and lends the values.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::BTreeMap;

use crate::{Selector, VariableValue};

/// Variables of one collection, each under a name.
pub struct NamedVariables {
    /// The name of the collection, which the name of each value starts with
    /// (`collection:name`).
    collection: &'static str,
    /// By their name in lower case.
    variables: BTreeMap<Vec<u8>, Named>,
}

/// A variable as it is read: `collection:name` and the value. Who reads it
/// shares it.
struct Named {
    /// With the name as it was first written.
    stored: VariableValue,
    /// With the first other spelling it was read by. Readers tend to agree
    /// on one: OWASP CRS sets `detection_paranoia_level`, and 190 of its
    /// rules read `DETECTION_PARANOIA_LEVEL`.
    respelled: OnceCell<VariableValue>,
}

impl Named {
    /// The variable of `collection` with its name spelled `key`.
    fn spelled(&self, collection: &str, key: &[u8]) -> VariableValue {
        let respell = || VariableValue::with_collection(collection.as_bytes(), key, self.stored.value());
        if self.stored.key() == key {
            return self.stored.clone();
        }
        let respelled = self.respelled.get_or_init(respell);
        if respelled.key() == key { respelled.clone() } else { respell() }
    }
}

/// `name` in lower case. Most names are written so, and are not copied.
fn lowercased(name: &[u8]) -> Cow<'_, [u8]> {
    if name.iter().any(u8::is_ascii_uppercase) { Cow::Owned(name.to_ascii_lowercase()) } else { Cow::Borrowed(name) }
}

impl NamedVariables {
    /// No variable yet, of the collection named `collection`.
    pub fn new(collection: &'static str) -> Self {
        NamedVariables { collection, variables: BTreeMap::new() }
    }

    /// The variable `key`, in any case.
    fn find(&self, key: &[u8]) -> Option<&Named> {
        self.variables.get(&*lowercased(key))
    }

    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.find(key).map(|variable| variable.stored.value())
    }

    /// Sets the value of `key`, the only one it has. A key that is there
    /// already, in any case, keeps its spelling.
    pub fn set(&mut self, key: &[u8], value: &[u8]) {
        let name = lowercased(key);
        match self.variables.get_mut(&*name) {
            Some(variable) => {
                variable.stored.set_value(value);
                variable.respelled.take();
            }
            None => {
                let stored = VariableValue::with_collection(self.collection.as_bytes(), key, value);
                self.variables.insert(name.into_owned(), Named { stored, respelled: OnceCell::new() });
            }
        }
    }

    pub fn remove(&mut self, key: &[u8]) {
        self.variables.remove(&*lowercased(key));
    }

    /// Appends what `selector` selects to `values`: the variable of a key,
    /// spelled as the key is; or every variable, or those whose name matches
    /// the expression, in the order of their names and spelled as stored.
    pub fn select(&self, selector: &Selector, values: &mut Vec<VariableValue>) {
        let stored = self.variables.values().map(|variable| &variable.stored);
        match selector {
            Selector::All => values.extend(stored.cloned()),
            Selector::Key(key) => {
                let key = key.as_bytes();
                values.extend(self.find(key).map(|variable| variable.spelled(self.collection, key)));
            }
            Selector::Regex(regex) => values.extend(stored.filter(|v| regex.is_match(v.key())).cloned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_binary_and_case_insensitive_values() {
        let mut tx = NamedVariables::new("TX");
        assert_eq!(tx.get(b"name"), None);
        tx.set(b"Name", b"\xff\0value");
        assert_eq!(tx.get(b"NAME"), Some(&b"\xff\0value"[..]));
        tx.set(b"name", b"");
        assert_eq!(tx.get(b"NAME"), Some(&b""[..]));
        let mut out = Vec::new();
        tx.select(&Selector::All, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].key_with_collection(), b"TX:Name");
        tx.remove(b"nAmE");
        assert_eq!(tx.get(b"Name"), None);
        tx.set(b"", b"empty key");
        assert_eq!(tx.get(b""), Some(&b"empty key"[..]));
    }

    /// Who names a variable gets it spelled as they do, with the value it
    /// has now.
    #[test]
    fn spelled_as_asked() {
        let mut tx = NamedVariables::new("TX");
        let read = |tx: &NamedVariables, key: &[u8]| {
            let mut out = Vec::new();
            tx.select(&Selector::Key(String::from_utf8(key.to_vec()).unwrap()), &mut out);
            out.iter().map(|v| [v.key_with_collection(), b"=", v.value()].concat()).collect::<Vec<_>>()
        };
        for value in [&b"1"[..], b"2"] {
            tx.set(b"level", value);
            for name in [&b"level"[..], b"LEVEL", b"Level", b"LEVEL"] {
                assert_eq!(read(&tx, name), [[b"TX:", name, b"=", value].concat()]);
            }
        }
        tx.remove(b"LEVEL");
        assert!(read(&tx, b"LEVEL").is_empty());
    }

    /// The whole collection and a regular expression visit the variables
    /// in the order of their names, whatever order they were set in and
    /// however they were written.
    #[test]
    fn visited_in_the_order_of_the_names() {
        let mut tx = NamedVariables::new("TX");
        for name in [&b"score"[..], b"Beta", b"alpha", b"0", b"SCORE", b"gamma"] {
            tx.set(name, name);
        }
        tx.remove(b"GAMMA");
        let names = |out: Vec<VariableValue>| {
            out.iter().map(|v| String::from_utf8_lossy(v.key_with_collection()).into_owned()).collect::<Vec<_>>()
        };
        let mut all = Vec::new();
        tx.select(&Selector::All, &mut all);
        assert_eq!(names(all), ["TX:0", "TX:alpha", "TX:Beta", "TX:score"]);
        assert_eq!(tx.get(b"Score"), Some(&b"SCORE"[..]));
        let mut some = Vec::new();
        tx.select(&Selector::regex("^[ab]").unwrap(), &mut some);
        assert_eq!(names(some), ["TX:alpha", "TX:Beta"]);
    }
}
