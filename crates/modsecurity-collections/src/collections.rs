//! The record of a transaction in each persistent collection.

use crate::{Collection, Persistent, StorageError, compartment_key};
use std::time::Duration;

/// The record of a transaction in a persistent collection: the storage, which
/// the engine owns, and what the keys of the record start with there.
pub struct CollectionBinding<'a> {
    storage: &'a dyn Collection,
    /// `SecCollectionTimeout`: what the transaction writes is gone when it
    /// has not been written again for this long.
    timeout: Option<Duration>,
    /// `SecWebAppId`: applications do not see each other's values.
    app: &'a [u8],
    /// The record: what `initcol`, `setsid`, `setuid` or `setrsc` named
    /// (empty until then).
    key: Vec<u8>,
}

impl CollectionBinding<'_> {
    /// The record of the transaction in the collection.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Names the record of the transaction in the collection.
    pub fn set_key(&mut self, key: Vec<u8>) {
        self.key = key;
    }

    /// The key of `name` in the storage.
    pub fn key_of(&self, name: &[u8]) -> Vec<u8> {
        compartment_key(name, &self.key, self.app)
    }

    /// The name in `key`, the key in the storage of a value of this record
    /// (what [`Self::key_of`] made it of).
    pub fn name_of<'k>(&self, key: &'k [u8]) -> &'k [u8] {
        &key[self.key.len() + self.app.len() + 2 * b"::".len()..]
    }

    pub fn get(&self, name: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.storage.get(&self.key_of(name))
    }

    pub fn set(&self, name: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.storage.set(&self.key_of(name), value, self.timeout)
    }

    /// Sets the value of `name` to what `compute` makes of the current one,
    /// in one step of the storage (see [`Collection::update`]).
    pub fn update(
        &self,
        name: &[u8],
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
    ) -> Result<Vec<u8>, StorageError> {
        self.storage.update(&self.key_of(name), compute, self.timeout)
    }

    pub fn remove(&self, name: &[u8]) -> Result<(), StorageError> {
        self.storage.remove(&self.key_of(name))
    }

    pub fn set_expiry(&self, name: &[u8], seconds: u64) -> Result<(), StorageError> {
        self.storage.set_expiry(&self.key_of(name), seconds, self.timeout)
    }

    /// Calls `visit(key, value)` for the values of the record, in the order
    /// of their names ([`Self::name_of`] the key in the storage). `visit`
    /// must not use the collection.
    pub fn walk(&self, visit: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        self.storage.walk(&self.key_of(b""), visit)
    }
}

/// The records of a transaction, by [`Persistent`].
pub struct Collections<'a>([CollectionBinding<'a>; Persistent::ALL.len()]);

impl<'a> Collections<'a> {
    /// The records of a transaction of the application `app`; `storage` gives
    /// the storage of each collection, and `timeout` is the one of what the
    /// transaction writes there (see [`Collection`]).
    pub fn new(storage: impl Fn(Persistent) -> &'a dyn Collection, app: &'a [u8], timeout: Option<Duration>) -> Self {
        Self(Persistent::ALL.map(|collection| CollectionBinding {
            storage: storage(collection),
            timeout,
            app,
            key: Vec::new(),
        }))
    }

    pub fn persistent(&self, collection: Persistent) -> &CollectionBinding<'a> {
        &self.0[collection as usize]
    }

    pub fn persistent_mut(&mut self, collection: Persistent) -> &mut CollectionBinding<'a> {
        &mut self.0[collection as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::in_memory_per_process::InMemoryPerProcess;
    use std::sync::Mutex;

    /// A storage that keeps the timeout of each write it is asked for.
    #[derive(Default)]
    struct Timeouts(Mutex<Vec<Option<Duration>>>);

    impl Collection for Timeouts {
        fn set(&self, _: &[u8], _: &[u8], timeout: Option<Duration>) -> Result<(), StorageError> {
            self.0.lock().unwrap().push(timeout);
            Ok(())
        }
        fn update(
            &self,
            _: &[u8],
            _: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
            timeout: Option<Duration>,
        ) -> Result<Vec<u8>, StorageError> {
            self.0.lock().unwrap().push(timeout);
            Ok(Vec::new())
        }
        fn remove(&self, _: &[u8]) -> Result<(), StorageError> {
            Ok(())
        }
        fn set_expiry(&self, _: &[u8], _: u64, timeout: Option<Duration>) -> Result<(), StorageError> {
            self.0.lock().unwrap().push(timeout);
            Ok(())
        }
        fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            Ok(None)
        }
        fn walk(&self, _: &[u8], _: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
            Ok(())
        }
    }

    /// Every write of a transaction is made with its timeout.
    #[test]
    fn writes_are_made_with_the_timeout_of_the_transaction() {
        for timeout in [None, Some(Duration::from_secs(600))] {
            let storage = Timeouts::default();
            let collections = Collections::new(|_| &storage, b"", timeout);
            collections.persistent(Persistent::Ip).set(b"a", b"1").unwrap();
            collections.persistent(Persistent::Session).update(b"a", &mut |_| Vec::new()).unwrap();
            collections.persistent(Persistent::Global).set_expiry(b"a", 5).unwrap();
            assert_eq!(*storage.0.lock().unwrap(), [timeout; 3]);
        }
    }

    /// A transaction reads the values of its record and its application
    /// only: one by its name (in any case), or all of them.
    #[test]
    fn a_record_is_read_by_name_or_whole() {
        let storage = InMemoryPerProcess::default();
        let of = |app: &'static [u8], record: &[u8]| {
            let mut collections = Collections::new(|_| &storage, app, None);
            collections.persistent_mut(Persistent::Ip).set_key(record.to_vec());
            collections
        };
        let (c, other_record, other_app) = (of(b"app", b"1.1.1.1"), of(b"app", b"1.1.1.10"), of(b"b", b"1.1.1.1"));
        let ip = c.persistent(Persistent::Ip);
        for (name, value) in [("Score", "1"), ("scan", "2"), ("hits", "3")] {
            ip.set(name.as_bytes(), value.as_bytes()).unwrap();
            other_record.persistent(Persistent::Ip).set(name.as_bytes(), b"other").unwrap();
            other_app.persistent(Persistent::Ip).set(name.as_bytes(), b"other").unwrap();
        }
        let entry = |name: &str, value: &str| (format!("1.1.1.1::app::{name}").into_bytes(), value.as_bytes().to_vec());

        assert_eq!(ip.key_of(b"SCORE"), b"1.1.1.1::app::score");
        assert_eq!(ip.get(b"SCORE").unwrap().as_deref(), Some(&b"1"[..]));
        assert_eq!(ip.get(b"scor").unwrap(), None);
        let mut all = Vec::new();
        ip.walk(&mut |key, value| all.push((key.to_vec(), value.to_vec()))).unwrap();
        assert_eq!(all, [entry("hits", "3"), entry("scan", "2"), entry("score", "1")]);
        assert_eq!(ip.name_of(b"1.1.1.1::app::a::b"), b"a::b");
    }
}
