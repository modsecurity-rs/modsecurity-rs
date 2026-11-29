//! A collection kept in a sorted key-value file that processes share: the
//! collection logic over a [`Store`] (LMDB or redb).
//!
//! The file holds each key with its `CollectionData::serialize` (value
//! and expiry). What is a collection's business, expiry and the values
//! a lookup gives, is here once; the backends only read and write the
//! file.
#![cfg(any(feature = "lmdb", feature = "redb"))]

use crate::backend::collection_data::CollectionData;
use crate::{Collection, StorageError};
use modsecurity_native::regex::Regex;
use modsecurity_types::KeyExclusions;
use modsecurity_types::variable_value::{VariableValue, move_to_front_reversed};

/// A sorted key-value file: what a backend does with it.
pub trait Store: Send + Sync {
    /// `read` of the data of `key`, in a read transaction; `None` when
    /// the key is not there.
    fn get<T>(&self, key: &[u8], read: impl FnOnce(&[u8]) -> T) -> Result<Option<T>, StorageError>;

    /// Writes `key` with the data `build` makes of its previous data (if
    /// any), in one write transaction. A failure leaves the key as it was.
    fn replace(&self, key: &[u8], build: impl FnOnce(Option<&[u8]>) -> Vec<u8>) -> Result<(), StorageError>;

    /// Deletes `key` if `when` accepts its data, in one write transaction.
    /// A key that is not there is not an error.
    fn delete(&self, key: &[u8], when: impl FnOnce(&[u8]) -> bool) -> Result<(), StorageError>;

    /// Calls `f(key, data)` for the keys that start with `prefix`, in
    /// order, in one read transaction. An entry that cannot be read ends
    /// the walk.
    fn walk(&self, prefix: &[u8], f: impl FnMut(&[u8], &[u8])) -> Result<(), StorageError>;
}

/// A collection called `name` in the file of `S`.
pub struct Stored<S> {
    name: String,
    store: S,
}

impl<S: Store + Default> Stored<S> {
    pub fn new(name: &str) -> Self {
        Stored { name: name.to_string(), store: S::default() }
    }
}

impl<S: Store> Stored<S> {
    /// Writes `key` with the record `build` makes of its previous one.
    fn replace(&self, key: &[u8], build: impl FnOnce(CollectionData) -> CollectionData) -> Result<(), StorageError> {
        self.store
            .replace(key, |previous| build(previous.map(CollectionData::from_bytes).unwrap_or_default()).serialize())
    }

    /// Deletes `key` if its value has expired. Cleaning up is best
    /// effort: an entry that could not be deleted is found expired again.
    fn del_if_expired(&self, key: &[u8]) {
        let _ = self.store.delete(key, |data| CollectionData::from_bytes(data).is_expired());
    }

    /// Calls `f(key, value)` for the entries whose key `selected` accepts,
    /// among those that start with `prefix`. Entries that have expired are
    /// left out and deleted afterwards ([`Self::del_if_expired`]); so are
    /// entries without a value.
    fn walk(
        &self,
        prefix: &[u8],
        selected: impl Fn(&[u8]) -> bool,
        mut f: impl FnMut(&[u8], &[u8]),
    ) -> Result<(), StorageError> {
        let mut expired = Vec::new();
        self.store.walk(prefix, |key, data| {
            if !selected(key) {
                return;
            }
            let record = CollectionData::from_bytes(data);
            if record.is_expired() {
                expired.push(key.to_vec());
            } else if let Some(value) = &record.value {
                f(key, value);
            }
        })?;
        for key in &expired {
            self.del_if_expired(key);
        }
        Ok(())
    }
}

impl<S: Store> Collection for Stored<S> {
    fn store_or_update_first(&self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.replace(key, |mut record| {
            record.set_value(value);
            record
        })
    }

    fn update_first(
        &self,
        key: &[u8],
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
    ) -> Result<Vec<u8>, StorageError> {
        // One write transaction: one process writes at a time.
        let mut stored = Vec::new();
        self.replace(key, |mut record| {
            if record.is_expired() {
                record = CollectionData::default();
            }
            stored = compute(record.value.as_deref());
            record.set_value(&stored);
            record
        })?;
        Ok(stored)
    }

    fn del(&self, key: &[u8]) -> Result<(), StorageError> {
        self.store.delete(key, |_| true)
    }

    fn set_expiry(&self, key: &[u8], expiry_seconds: u64) -> Result<(), StorageError> {
        self.replace(key, |mut record| {
            record.set_expiry(expiry_seconds);
            record
        })
    }

    fn resolve_first(&self, var: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        // The read transaction is over once `get` returns: an expired item
        // can be deleted then.
        match self.store.get(var, CollectionData::from_bytes)? {
            Some(record) if record.is_expired() => {
                self.del_if_expired(var);
                Ok(None)
            }
            Some(record) => Ok(record.value),
            None => Ok(None),
        }
    }

    fn resolve_multi_matches(
        &self,
        var: &[u8],
        l: &mut Vec<VariableValue>,
        ke: &KeyExclusions,
    ) -> Result<(), StorageError> {
        let name = self.name.as_bytes();
        let start = l.len();
        // Every key, or the key `var` alone.
        self.walk(
            var,
            |k| (var.is_empty() || k == var) && !ke.to_omit(k),
            |k, d| l.push(VariableValue::with_collection(name, k, d)),
        )?;
        move_to_front_reversed(l, start);
        Ok(())
    }

    fn resolve_regex(
        &self,
        prefix: &[u8],
        r: &Regex,
        l: &mut Vec<VariableValue>,
        ke: &KeyExclusions,
    ) -> Result<(), StorageError> {
        let name = self.name.as_bytes();
        let start = l.len();
        let selected = |k: &[u8]| r.is_match(&k[prefix.len()..]) && !ke.to_omit(k);
        self.walk(prefix, selected, |k, d| l.push(VariableValue::with_collection(name, k, d)))?;
        move_to_front_reversed(l, start);
        Ok(())
    }
}
