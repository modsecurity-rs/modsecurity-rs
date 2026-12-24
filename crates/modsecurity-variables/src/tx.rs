//! The `TX` variables, which rules set. They belong to one transaction and
//! go away with it: reading them takes no lock, cannot fail, and lends the
//! values. Names compare without case.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::BTreeMap;

use crate::{Selector, VariableValue};

/// The variables, by their name in lower case.
#[derive(Default)]
pub struct TxVariables(BTreeMap<Vec<u8>, TxVariable>);

/// A variable as a rule sees it: `TX:name` and the value. A rule that reads
/// it shares it.
struct TxVariable {
    /// With the name as it was first written.
    stored: VariableValue,
    /// With the first other spelling a rule asked for: OWASP CRS sets
    /// `tx.detection_paranoia_level`, and 190 of its rules read
    /// `TX:DETECTION_PARANOIA_LEVEL`.
    respelled: OnceCell<VariableValue>,
}

impl TxVariable {
    /// The variable with its name spelled `key`.
    fn spelled(&self, key: &[u8]) -> VariableValue {
        let respell = || VariableValue::with_collection(b"TX", key, self.stored.value());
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

impl TxVariables {
    /// The variable `key`, in any case.
    fn find(&self, key: &[u8]) -> Option<&TxVariable> {
        self.0.get(&*lowercased(key))
    }

    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.find(key).map(|variable| variable.stored.value())
    }

    /// Sets the value of `key`, the only one it has. A key that is there
    /// already, in any case, keeps its spelling.
    pub fn set(&mut self, key: &[u8], value: &[u8]) {
        let name = lowercased(key);
        match self.0.get_mut(&*name) {
            Some(variable) => {
                variable.stored.set_value(value);
                variable.respelled.take();
            }
            None => {
                let stored = VariableValue::with_collection(b"TX", key, value);
                self.0.insert(name.into_owned(), TxVariable { stored, respelled: OnceCell::new() });
            }
        }
    }

    pub fn remove(&mut self, key: &[u8]) {
        self.0.remove(&*lowercased(key));
    }

    /// Appends what `selector` selects to `values`: the variable of a key,
    /// spelled as the key is; or every variable, or those whose name matches
    /// the expression, in the order of their names and spelled as stored.
    pub fn select(&self, selector: &Selector, values: &mut Vec<VariableValue>) {
        let stored = self.0.values().map(|variable| &variable.stored);
        match selector {
            Selector::All => values.extend(stored.cloned()),
            Selector::Key(key) => {
                let key = key.as_bytes();
                values.extend(self.find(key).map(|variable| variable.spelled(key)));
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
        let mut tx = TxVariables::default();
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

    /// A rule that names a variable gets it spelled as the rule does, with
    /// the value it has now.
    #[test]
    fn spelled_as_asked() {
        let mut tx = TxVariables::default();
        let read = |tx: &TxVariables, key: &[u8]| {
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
        let mut tx = TxVariables::default();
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
