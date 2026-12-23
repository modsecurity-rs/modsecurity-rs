//! The collections of a transaction: its `TX` variables, and its record in
//! each persistent collection.

use crate::tx::TxVariables;
use crate::{Collection, KeyExclusions, Persistent, StorageError, compartment_key, is_selected};
use modsecurity_native::regex::Regex;
use modsecurity_types::variable_value::VariableValue;
use std::time::Duration;

/// The record of a transaction in a persistent collection: the storage, which
/// the engine owns, and what the keys of the record start with there.
pub struct CollectionBinding<'a> {
    collection: Persistent,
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
    fn key_of(&self, name: &[u8]) -> Vec<u8> {
        compartment_key(name, &self.key, self.app)
    }

    /// The variable a rule sees for `value`: its name is the key in the
    /// storage.
    fn variable(&self, key: &[u8], value: &[u8]) -> VariableValue {
        VariableValue::with_collection(self.collection.name().as_bytes(), key, value)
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

    /// Appends the value of `name` to `out`, unless `exclusions` excludes it.
    pub fn resolve(
        &self,
        name: &[u8],
        out: &mut Vec<VariableValue>,
        exclusions: &KeyExclusions,
    ) -> Result<(), StorageError> {
        if !exclusions.excludes(name) {
            let key = self.key_of(name);
            out.extend(self.storage.get(&key)?.map(|value| self.variable(&key, &value)));
        }
        Ok(())
    }

    /// Appends the variables of the record whose name matches `regex` (all of
    /// them without one) and `exclusions` does not exclude to `out`, the last
    /// name first.
    pub fn resolve_names(
        &self,
        regex: Option<&Regex>,
        out: &mut Vec<VariableValue>,
        exclusions: &KeyExclusions,
    ) -> Result<(), StorageError> {
        let start = out.len();
        let record = self.key_of(b"");
        self.storage.walk(&record, &mut |key, value| {
            if is_selected(&key[record.len()..], regex, exclusions) {
                out.push(self.variable(key, value));
            }
        })?;
        out[start..].reverse();
        Ok(())
    }
}

/// The collections of a transaction.
pub struct Collections<'a> {
    pub tx: TxVariables,
    /// By [`Persistent`].
    persistent: [CollectionBinding<'a>; Persistent::ALL.len()],
}

impl<'a> Collections<'a> {
    /// The collections of a transaction of the application `app`; `storage`
    /// gives the storage of each persistent one, and `timeout` is the one of
    /// what it writes there (see [`Collection`]).
    pub fn new(storage: impl Fn(Persistent) -> &'a dyn Collection, app: &'a [u8], timeout: Option<Duration>) -> Self {
        let persistent = Persistent::ALL.map(|collection| CollectionBinding {
            collection,
            storage: storage(collection),
            timeout,
            app,
            key: Vec::new(),
        });
        Self { tx: TxVariables::default(), persistent }
    }

    pub fn persistent(&self, collection: Persistent) -> &CollectionBinding<'a> {
        &self.persistent[collection as usize]
    }

    pub fn persistent_mut(&mut self, collection: Persistent) -> &mut CollectionBinding<'a> {
        &mut self.persistent[collection as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeyExclusion;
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

    /// What a rule reads of a record: the values of the record and the
    /// application, by the name (in any case), an expression, or all.
    #[test]
    fn a_record_is_read_by_name_or_expression() {
        let storage = InMemoryPerProcess::new();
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
        let text = |out: Vec<VariableValue>| {
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            out.iter().map(|v| (text(v.key_with_collection()), text(v.value()))).collect::<Vec<_>>()
        };
        let one = |name: &[u8], exclusions: &KeyExclusions| {
            let mut out = Vec::new();
            ip.resolve(name, &mut out, exclusions).unwrap();
            text(out)
        };
        let several = |regex: Option<&str>, exclusions: &KeyExclusions| {
            let mut out = Vec::new();
            ip.resolve_names(regex.map(|r| Regex::new(r).unwrap()).as_ref(), &mut out, exclusions).unwrap();
            text(out)
        };
        let shown = |name: &str, value: &str| (format!("IP:1.1.1.1::app::{name}"), value.to_string());
        let (all, no_scan) = (KeyExclusions::default(), KeyExclusions::from_iter([KeyExclusion::string("SCAN")]));

        assert_eq!(one(b"SCORE", &all), [shown("score", "1")]);
        assert_eq!(one(b"scor", &all), []);
        assert_eq!(one(b"scan", &no_scan), []);
        assert_eq!(several(None, &all), [shown("score", "1"), shown("scan", "2"), shown("hits", "3")]);
        assert_eq!(several(None, &no_scan), [shown("score", "1"), shown("hits", "3")]);
        assert_eq!(several(Some("^s"), &all), [shown("score", "1"), shown("scan", "2")]);
        assert_eq!(several(Some("^1"), &all), [], "the name alone");
    }
}
