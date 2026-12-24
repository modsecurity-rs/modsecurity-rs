//! What a variable resolves to: [`VariableValue`], and where in the
//! request it was found, [`VariableOrigin`].
//!
//! Keys and values are byte strings: they come straight from the HTTP
//! request.

use std::sync::{Arc, OnceLock};

/// Where a value was found in the original request; the logs write it
/// `v<offset>,<length>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VariableOrigin {
    pub offset: usize,
    pub length: usize,
}

/// Where a value came from. Almost every value has one origin, which is
/// kept inline.
pub type Origins = smallvec::SmallVec<[VariableOrigin; 1]>;

/// A resolved variable: collection name, key and value, plus where the value
/// came from. Resolution produces owned values in a `Vec`.
///
/// Resolving a collection (e.g. `ARGS`, once per rule that targets it)
/// copies its values, so the data is shared behind a reference count and a
/// copy only bumps it; the rare modifications (`set_value`, `add_origin`)
/// copy on write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VariableValue(Arc<Data>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Data {
    /// `collection:key` (or just `key`), then the value.
    bytes: Vec<u8>,
    /// Length of the `collection:key` / `key` part of `bytes`.
    kwc_len: usize,
    /// Length of the collection name (`None`: no collection).
    collection_len: Option<usize>,
    origin: Origins,
    /// See [`VariableValue::byte_summary`].
    byte_summary: ByteSummary,
}

/// What was computed from the bytes of a value, once it was. It says
/// nothing the value does not, so two values are equal whatever theirs is.
#[derive(Debug, Clone, Default)]
struct ByteSummary(OnceLock<u32>);

impl PartialEq for ByteSummary {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for ByteSummary {}

impl VariableValue {
    /// A value with a key but no collection name.
    pub fn new(key: &[u8], value: &[u8]) -> Self {
        VariableValue(Arc::new(Data { bytes: [key, value].concat(), kwc_len: key.len(), ..Data::default() }))
    }

    /// A value of `collection`: its full name is `collection:key`.
    pub fn with_collection(collection: &[u8], key: &[u8], value: &[u8]) -> Self {
        VariableValue(Arc::new(Data {
            bytes: [collection, b":", key, value].concat(),
            kwc_len: collection.len() + 1 + key.len(),
            collection_len: Some(collection.len()),
            ..Data::default()
        }))
    }

    pub fn key(&self) -> &[u8] {
        let kwc = self.key_with_collection();
        match self.0.collection_len {
            Some(n) => &kwc[n + 1..],
            None => kwc,
        }
    }

    pub fn key_with_collection(&self) -> &[u8] {
        &self.0.bytes[..self.0.kwc_len]
    }

    pub fn collection(&self) -> &[u8] {
        &self.0.bytes[..self.0.collection_len.unwrap_or(0)]
    }

    pub fn value(&self) -> &[u8] {
        &self.0.bytes[self.0.kwc_len..]
    }

    pub fn set_value(&mut self, value: &[u8]) {
        let data = Arc::make_mut(&mut self.0);
        data.bytes.truncate(data.kwc_len);
        data.bytes.extend_from_slice(value);
        data.byte_summary = ByteSummary::default();
    }

    /// `summarize` of the value, computed the first time it is asked for
    /// and kept with the value, for all its copies: a value of the request
    /// is looked at by hundreds of rules, and what they first want to know
    /// about its bytes is the same each time. The caller decides what the
    /// number means, and always asks with the same function.
    pub fn byte_summary(&self, summarize: impl FnOnce(&[u8]) -> u32) -> u32 {
        *self.0.byte_summary.0.get_or_init(|| summarize(self.value()))
    }

    pub fn add_origin(&mut self, origin: VariableOrigin) {
        Arc::make_mut(&mut self.0).origin.push(origin);
    }

    /// Removes the origins (for a value that is replaced).
    pub fn clear_origins(&mut self) {
        Arc::make_mut(&mut self.0).origin.clear();
    }

    pub fn origin(&self) -> &[VariableOrigin] {
        &self.0.origin
    }

    pub fn reserve_origin(&mut self, additional: usize) {
        Arc::make_mut(&mut self.0).origin.reserve(additional);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessors_and_copy_on_write() {
        let v = VariableValue::with_collection(b"ARGS", b"a:b", b"1");
        assert_eq!((v.collection(), v.key(), v.key_with_collection()), (&b"ARGS"[..], &b"a:b"[..], &b"ARGS:a:b"[..]));
        let e = VariableValue::with_collection(b"", b"", b"");
        assert_eq!((e.collection(), e.key(), e.key_with_collection()), (&b""[..], &b""[..], &b":"[..]));
        let n = VariableValue::new(b"k", b"v");
        assert_eq!((n.collection(), n.key(), n.key_with_collection()), (&b""[..], &b"k"[..], &b"k"[..]));

        let mut c = v.clone();
        c.set_value(b"2");
        c.add_origin(VariableOrigin { offset: 0, length: 1 });
        assert_eq!((v.value(), v.origin().len()), (&b"1"[..], 0));
        assert_eq!((c.value(), c.origin().len()), (&b"2"[..], 1));
    }

    /// The summary is computed once for a value and its copies, and again
    /// after the value changes; it is not part of what a value is.
    #[test]
    fn byte_summary_is_kept_until_the_value_changes() {
        let len = |bytes: &[u8]| bytes.len() as u32;
        let mut v = VariableValue::with_collection(b"ARGS", b"a", b"123");
        let copy = v.clone();
        assert_eq!(v.byte_summary(len), 3);
        assert_eq!(copy.byte_summary(|_| unreachable!("computed already")), 3);
        assert_eq!(v, VariableValue::with_collection(b"ARGS", b"a", b"123"));
        v.set_value(b"12345");
        assert_eq!(v.byte_summary(len), 5);
        assert_eq!(copy.byte_summary(len), 3);
    }
}
