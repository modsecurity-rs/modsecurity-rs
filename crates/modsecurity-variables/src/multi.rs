//! A variable with values under keys (the headers of a request, its
//! arguments). Keys compare without case, and a key can have many values.
//!
//! The values are in the order they were added. Those of one key are given
//! the most recent first: which of two headers of one name counts is not
//! something to change in passing.
//!
//! A key is found by going through the values: there are few (as many as a
//! request has headers), and most readers visit all of them anyway.

use crate::{Selector, VariableOrigin, VariableValue};

/// A value and, for a variable [with names](MultiVariable::with_names), its
/// key as a value of the names, with the key's own origin.
#[derive(Debug, Clone)]
struct Entry {
    value: VariableValue,
    name: Option<VariableValue>,
}

impl Entry {
    fn name(&self) -> &VariableValue {
        self.name.as_ref().expect("a variable with names")
    }
}

/// A variable with values under keys.
#[derive(Debug, Clone)]
pub struct MultiVariable {
    name: &'static str,
    /// In the order they were added.
    entries: Vec<Entry>,
    /// The name of the variable of its keys, if it has one.
    names: Option<&'static str>,
}

impl MultiVariable {
    /// An empty variable; it allocates nothing until a value is added.
    pub fn new(name: &'static str) -> Self {
        MultiVariable { name, entries: Vec::new(), names: None }
    }

    /// The variable, whose keys are also a variable, named `names`: see
    /// [`Self::names`].
    pub fn with_names(self, names: &'static str) -> Self {
        MultiVariable { names: Some(names), ..self }
    }

    /// The keys as a variable of their own. Only a variable made
    /// [`Self::with_names`] has them.
    pub fn names(&self) -> Names<'_> {
        assert!(self.names.is_some(), "{} has no names variable", self.name);
        Names { of: self }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds a value under `key`, which is at `offset` of the input as it is.
    pub fn add(&mut self, key: &[u8], value: &[u8], offset: usize) {
        let origin = VariableOrigin { offset, length: value.len() };
        self.add_at(key, value, origin, origin);
    }

    /// Adds a value under `key`, made of what the input has at `origin`.
    /// The key is at `key_origin`, which only a variable with names keeps.
    pub fn add_at(&mut self, key: &[u8], value: &[u8], origin: VariableOrigin, key_origin: VariableOrigin) {
        let mut value = VariableValue::with_collection(self.name.as_bytes(), key, value);
        value.add_origin(origin);
        let name = self.names.map(|names| {
            let mut name = VariableValue::with_collection(names.as_bytes(), key, key);
            name.add_origin(key_origin);
            name
        });
        self.entries.push(Entry { value, name });
    }

    /// The values, in the order they were added.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &VariableValue> {
        self.entries.iter().map(|entry| &entry.value)
    }

    /// The values under `key`, the most recent first.
    pub fn get_all(&self, key: &[u8]) -> impl Iterator<Item = &VariableValue> {
        self.entries_of(key).map(|entry| &entry.value)
    }

    /// The most recent value under `key`.
    pub fn last(&self, key: &[u8]) -> Option<&[u8]> {
        self.get_all(key).next().map(VariableValue::value)
    }

    /// Appends what `selector` selects to `values`: every value, or those
    /// whose key matches the expression, in the order they were added; or
    /// the values under a key, the most recent first.
    pub fn select(&self, selector: &Selector, values: &mut Vec<VariableValue>) {
        self.extend_with_selected(values, selector, |entry| &entry.value);
    }

    fn entries_of(&self, key: &[u8]) -> impl Iterator<Item = &Entry> {
        self.entries.iter().rev().filter(move |entry| entry.value.key().eq_ignore_ascii_case(key))
    }

    /// Extends `values` with the value or the name (`part`) of the entries
    /// that `selector` selects. All of them are copied at once, not pushed
    /// one by one: a rule that reads a variable with many values spends its
    /// time here.
    fn extend_with_selected(
        &self,
        values: &mut Vec<VariableValue>,
        selector: &Selector,
        part: impl Fn(&Entry) -> &VariableValue,
    ) {
        match selector {
            Selector::All => values.extend(self.entries.iter().map(|entry| part(entry).clone())),
            Selector::Key(key) => values.extend(self.entries_of(key.as_bytes()).map(|entry| part(entry).clone())),
            Selector::Regex(regex) => {
                let selected = self.entries.iter().filter(|entry| regex.is_match(entry.value.key()));
                values.extend(selected.map(|entry| part(entry).clone()));
            }
        }
    }
}

/// The keys of a [`MultiVariable`] as a variable of their own: a value for
/// each value of the variable, with the key as its key and as its value, and
/// where the key is in the input as its origin.
#[derive(Clone, Copy)]
pub struct Names<'v> {
    of: &'v MultiVariable,
}

impl<'v> Names<'v> {
    /// As [`MultiVariable::iter`].
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &'v VariableValue> {
        self.of.entries.iter().map(Entry::name)
    }

    /// As [`MultiVariable::get_all`].
    pub fn get_all(&self, key: &[u8]) -> impl Iterator<Item = &'v VariableValue> {
        self.of.entries_of(key).map(Entry::name)
    }

    /// As [`MultiVariable::select`].
    pub fn select(&self, selector: &Selector, values: &mut Vec<VariableValue>) {
        self.of.extend_with_selected(values, selector, Entry::name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selectors() -> [Selector; 3] {
        [Selector::All, Selector::Key("A".to_string()), Selector::regex("^a").unwrap()]
    }

    /// The names are given as the values are, each key as the value, with
    /// the key's origin.
    #[test]
    fn names_are_the_keys_where_they_are() {
        let mut args = MultiVariable::new("ARGS").with_names("ARGS_NAMES");
        let origin = |offset, length| VariableOrigin { offset, length };
        for (k, v, at) in [(&b"a"[..], &b"1"[..], 3), (b"b", b"22", 0), (b"a", b"333", 9), (b"", b"x", 1)] {
            args.add_at(k, v, origin(at + 100, v.len()), origin(at, k.len()));
        }
        let names = args.names();
        // The name that goes with a value: its key is 100 before it.
        let name_of = |v: &VariableValue| {
            let mut name = VariableValue::with_collection(b"ARGS_NAMES", v.key(), v.key());
            name.add_origin(origin(v.origins()[0].offset - 100, v.key().len()));
            name
        };

        assert_eq!(names.iter().count(), 4);
        assert_eq!(names.iter().next().unwrap().origins(), &[origin(3, 1)]);
        assert!(names.iter().cloned().eq(args.iter().map(name_of)));
        assert!(names.get_all(b"A").cloned().eq(args.get_all(b"A").map(name_of)));
        for selector in selectors() {
            let (mut of_names, mut of_args) = (Vec::new(), Vec::new());
            names.select(&selector, &mut of_names);
            args.select(&selector, &mut of_args);
            assert_eq!(of_names, of_args.iter().map(name_of).collect::<Vec<_>>());
        }
    }

    /// The values are in the order they were added, those of one key the
    /// most recent first; a selection is appended to what is there.
    #[test]
    fn the_order_of_the_values() {
        let mut args = MultiVariable::new("ARGS");
        for (k, v) in [(&b"a"[..], &b"1"[..]), (b"b", b"2"), (b"a", b"3")] {
            args.add(k, v, 0);
        }
        assert!(args.iter().map(VariableValue::value).eq([b"1", b"2", b"3"]));
        assert!(args.get_all(b"A").map(VariableValue::value).eq([b"3", b"1"]));
        assert_eq!((args.last(b"A"), args.last(b"c")), (Some(&b"3"[..]), None));

        let mut values = vec![VariableValue::new(b"existing", b"x")];
        for selector in selectors() {
            args.select(&selector, &mut values);
        }
        assert_eq!(values.iter().flat_map(VariableValue::value).copied().collect::<Vec<_>>(), b"x1233113");
    }
}
