//! A value of a variable, [`VariableValue`], and where in the input it was
//! found, [`VariableOrigin`].
//!
//! Names and values are bytes: they are the input's, which need not be text.

use std::sync::{Arc, OnceLock};

use modsecurity_codec::classes::Classes;

/// Where in the input a value was found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VariableOrigin {
    pub offset: usize,
    pub length: usize,
}

/// Almost every value has one origin, which is kept inline.
type Origins = smallvec::SmallVec<[VariableOrigin; 1]>;

/// A value of a variable: its name (`collection:key`, or a key alone), its
/// bytes, and where they were found.
///
/// Many readers copy a value and few change one, so the copies share it: a
/// copy is a reference count, and a change (`set_value`, `add_origin`) copies
/// the data when it is shared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VariableValue(Arc<Data>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Data {
    /// The full name, then the value.
    bytes: Vec<u8>,
    /// The length of the full name.
    full_name_len: usize,
    /// The length of the name of the collection, if it has one.
    collection_len: Option<usize>,
    origins: Origins,
    /// See [`VariableValue::classes`].
    classes: KeptClasses,
}

/// The classes of a value, once they were asked for. They say nothing the
/// value does not, so two values are equal whatever theirs is.
#[derive(Debug, Clone, Default)]
struct KeptClasses(OnceLock<Classes>);

impl PartialEq for KeptClasses {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for KeptClasses {}

impl VariableValue {
    /// A value whose name is `key` alone.
    pub fn new(key: &[u8], value: &[u8]) -> Self {
        VariableValue(Arc::new(Data { bytes: [key, value].concat(), full_name_len: key.len(), ..Data::default() }))
    }

    /// A value named `collection:key`.
    pub fn with_collection(collection: &[u8], key: &[u8], value: &[u8]) -> Self {
        VariableValue(Arc::new(Data {
            bytes: [collection, b":", key, value].concat(),
            full_name_len: collection.len() + 1 + key.len(),
            collection_len: Some(collection.len()),
            ..Data::default()
        }))
    }

    /// The name without the collection.
    pub fn key(&self) -> &[u8] {
        let full_name = self.full_name();
        match self.0.collection_len {
            Some(n) => &full_name[n + 1..],
            None => full_name,
        }
    }

    /// The name: `collection:key`, or the key alone.
    pub fn full_name(&self) -> &[u8] {
        &self.0.bytes[..self.0.full_name_len]
    }

    /// The name of the collection; empty without one.
    pub fn collection(&self) -> &[u8] {
        &self.0.bytes[..self.0.collection_len.unwrap_or(0)]
    }

    pub fn value(&self) -> &[u8] {
        &self.0.bytes[self.0.full_name_len..]
    }

    pub fn set_value(&mut self, value: &[u8]) {
        let data = Arc::make_mut(&mut self.0);
        data.bytes.truncate(data.full_name_len);
        data.bytes.extend_from_slice(value);
        data.classes = KeptClasses::default();
    }

    /// The kinds of bytes of the value, read the first time they are asked
    /// for and kept with the value, for all its copies.
    pub fn classes(&self) -> Classes {
        *self.0.classes.0.get_or_init(|| Classes::of(self.value()))
    }

    pub fn add_origin(&mut self, origin: VariableOrigin) {
        Arc::make_mut(&mut self.0).origins.push(origin);
    }

    /// Forgets where the value was found (for one that is replaced).
    pub fn clear_origins(&mut self) {
        Arc::make_mut(&mut self.0).origins.clear();
    }

    /// Where the value was found: in many places for one computed from them,
    /// in none for one that is not from the input.
    pub fn origins(&self) -> &[VariableOrigin] {
        &self.0.origins
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessors_and_copy_on_write() {
        let v = VariableValue::with_collection(b"ARGS", b"a:b", b"1");
        assert_eq!((v.collection(), v.key(), v.full_name()), (&b"ARGS"[..], &b"a:b"[..], &b"ARGS:a:b"[..]));
        let e = VariableValue::with_collection(b"", b"", b"");
        assert_eq!((e.collection(), e.key(), e.full_name()), (&b""[..], &b""[..], &b":"[..]));
        let n = VariableValue::new(b"k", b"v");
        assert_eq!((n.collection(), n.key(), n.full_name()), (&b""[..], &b"k"[..], &b"k"[..]));

        let mut c = v.clone();
        c.set_value(b"2");
        c.add_origin(VariableOrigin { offset: 0, length: 1 });
        assert_eq!((v.value(), v.origins().len()), (&b"1"[..], 0));
        assert_eq!((c.value(), c.origins().len()), (&b"2"[..], 1));
    }

    /// The classes follow the value when it changes, also once they were
    /// asked for; they are not part of what a value is.
    #[test]
    fn classes_follow_the_value() {
        let mut v = VariableValue::with_collection(b"ARGS", b"a", b"123");
        let copy = v.clone();
        assert!(v.classes().is_plain());
        assert_eq!(v, VariableValue::with_collection(b"ARGS", b"a", b"123"));
        v.set_value(b"%41");
        assert_eq!(v.classes(), Classes::PERCENT);
        assert!(copy.classes().is_plain());
    }
}
