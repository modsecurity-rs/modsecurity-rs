//! The values of one thing in a storage.

use crate::{Key, Storage, StorageError};
use std::time::Duration;

/// The values of one thing (an address, a session, ...) in a storage, by
/// their names. The names ignore case.
///
/// The key of a value in the storage is `record::application::name`, with
/// the name in lower case. The record and the application are kept as they
/// are: two session ids that differ in case are two sessions.
pub struct Record<'a> {
    storage: &'a dyn Storage,
    /// The timeout of what is written (see [`Storage`]).
    timeout: Option<Duration>,
    /// Applications that share a storage do not see each other's values.
    app: &'a [u8],
    /// Which record it is (empty until it is said).
    key: Vec<u8>,
    /// `key::application::`, the group of its values in the storage.
    group: Vec<u8>,
}

impl<'a> Record<'a> {
    /// A record of the application `app` in `storage`, whose key is not
    /// known yet ([`Self::set_key`]). What is written to it has `timeout`
    /// (see [`Storage`]).
    pub fn new(storage: &'a dyn Storage, app: &'a [u8], timeout: Option<Duration>) -> Self {
        let mut record = Record { storage, timeout, app, key: Vec::new(), group: Vec::new() };
        record.set_key(Vec::new());
        record
    }

    /// Which record it is: the address, the id of the session, ...
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn set_key(&mut self, key: Vec<u8>) {
        self.group = [&key, &b"::"[..], self.app, b"::"].concat();
        self.key = key;
    }

    /// The key of the value `name` in the storage.
    pub fn key_of(&self, name: &[u8]) -> Vec<u8> {
        let mut key = Vec::with_capacity(self.group.len() + name.len());
        key.extend_from_slice(&self.group);
        key.extend(name.iter().map(u8::to_ascii_lowercase));
        key
    }

    /// The name in `key`, which [`Self::key_of`] made.
    pub fn name_of<'k>(&self, key: &'k [u8]) -> &'k [u8] {
        &key[self.group.len()..]
    }

    /// `with` of the key of `name` in the storage.
    fn at<T>(&self, name: &[u8], with: impl FnOnce(Key<'_>) -> T) -> T {
        with(Key { group: &self.group, name: &name.to_ascii_lowercase() })
    }

    pub fn get(&self, name: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.at(name, |key| self.storage.get(key))
    }

    pub fn set(&self, name: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.at(name, |key| self.storage.set(key, value, self.timeout))
    }

    /// Sets the value of `name` to what `compute` makes of the current one,
    /// in one step of the storage (see [`Storage::update`]).
    pub fn update(
        &self,
        name: &[u8],
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
    ) -> Result<Vec<u8>, StorageError> {
        self.at(name, |key| self.storage.update(key, compute, self.timeout))
    }

    pub fn remove(&self, name: &[u8]) -> Result<(), StorageError> {
        self.at(name, |key| self.storage.remove(key))
    }

    /// Makes the value of `name` expire `after` this long.
    pub fn set_expiry(&self, name: &[u8], after: Duration) -> Result<(), StorageError> {
        self.at(name, |key| self.storage.set_expiry(key, after, self.timeout))
    }

    /// Calls `visit(name, value)` for the values of the record, in the order
    /// of their names. `visit` must not use the storage.
    pub fn walk(&self, visit: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        self.storage.walk(&self.group, visit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::in_memory::InMemory;
    use std::sync::Mutex;

    /// A storage that keeps the timeout of each write it is asked for.
    #[derive(Default)]
    struct Timeouts(Mutex<Vec<Option<Duration>>>);

    impl Storage for Timeouts {
        fn set(&self, _: Key<'_>, _: &[u8], timeout: Option<Duration>) -> Result<(), StorageError> {
            self.0.lock().unwrap().push(timeout);
            Ok(())
        }
        fn update(
            &self,
            _: Key<'_>,
            _: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
            timeout: Option<Duration>,
        ) -> Result<Vec<u8>, StorageError> {
            self.0.lock().unwrap().push(timeout);
            Ok(Vec::new())
        }
        fn remove(&self, _: Key<'_>) -> Result<(), StorageError> {
            Ok(())
        }
        fn set_expiry(&self, _: Key<'_>, _: Duration, timeout: Option<Duration>) -> Result<(), StorageError> {
            self.0.lock().unwrap().push(timeout);
            Ok(())
        }
        fn get(&self, _: Key<'_>) -> Result<Option<Vec<u8>>, StorageError> {
            Ok(None)
        }
        fn walk(&self, _: &[u8], _: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
            Ok(())
        }
    }

    /// Every write is made with the timeout of the record.
    #[test]
    fn writes_are_made_with_the_timeout_of_the_record() {
        for timeout in [None, Some(Duration::from_secs(600))] {
            let storage = Timeouts::default();
            let record = Record::new(&storage, b"", timeout);
            record.set(b"a", b"1").unwrap();
            record.update(b"a", &mut |_| Vec::new()).unwrap();
            record.set_expiry(b"a", Duration::from_secs(5)).unwrap();
            assert_eq!(*storage.0.lock().unwrap(), [timeout; 3]);
        }
    }

    /// A record has the values of its key and its application only: one by
    /// its name (in any case), or all of them.
    #[test]
    fn a_record_is_read_by_name_or_whole() {
        let storage = InMemory::default();
        let of = |app: &'static [u8], record: &[u8]| {
            let mut of = Record::new(&storage, app, None);
            of.set_key(record.to_vec());
            of
        };
        let (ip, other_record, other_app) = (of(b"app", b"1.1.1.1"), of(b"app", b"1.1.1.10"), of(b"b", b"1.1.1.1"));
        for (name, value) in [("Score", "1"), ("scan", "2"), ("hits", "3")] {
            ip.set(name.as_bytes(), value.as_bytes()).unwrap();
            other_record.set(name.as_bytes(), b"other").unwrap();
            other_app.set(name.as_bytes(), b"other").unwrap();
        }
        let entry = |name: &str, value: &str| (name.as_bytes().to_vec(), value.as_bytes().to_vec());

        assert_eq!(ip.key_of(b"SCORE"), b"1.1.1.1::app::score");
        assert_eq!(ip.get(b"SCORE").unwrap().as_deref(), Some(&b"1"[..]));
        assert_eq!(ip.get(b"scor").unwrap(), None);
        let mut all = Vec::new();
        ip.walk(&mut |name, value| all.push((name.to_vec(), value.to_vec()))).unwrap();
        assert_eq!(all, [entry("hits", "3"), entry("scan", "2"), entry("score", "1")]);
        assert_eq!(ip.name_of(b"1.1.1.1::app::a::b"), b"a::b");
    }
}
