//! Collection ownership and the persistent records selected for a transaction.
//!
//! Persistent backends belong to the engine. Each transaction binds a backend
//! to its own selected record key, while owning its TX variables outright.

use crate::transaction::TxVariables;
use crate::{Collection, Persistent, StorageError, compartment_key};
use modsecurity_native::regex::Regex;
use modsecurity_types::KeyExclusions;
use modsecurity_types::variable_value::VariableValue;

/// A shared backend and the record selected by `initcol`, `setsid`, `setuid`
/// or `setrsc`. Keeping them together prevents callers from accidentally
/// mixing collections and keys. The web application compartment is supplied
/// by the rule set.
pub struct CollectionBinding<'a> {
    backend: &'a dyn Collection,
    /// The record of the transaction in the collection: what `initcol`,
    /// `setsid`, `setuid` or `setrsc` named (empty until then).
    key: Vec<u8>,
}

impl<'a> CollectionBinding<'a> {
    fn new(backend: &'a dyn Collection) -> Self {
        Self { backend, key: Vec::new() }
    }

    /// The record of the transaction in the collection.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Names the record of the transaction in the collection.
    pub fn set_key(&mut self, key: Vec<u8>) {
        self.key = key;
    }

    /// The key of `name` in the storage, for the application `app`.
    fn key_of(&self, name: &[u8], app: &[u8]) -> Vec<u8> {
        compartment_key(name, &self.key, app)
    }

    pub fn get(&self, name: &[u8], app: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.backend.get(&self.key_of(name, app))
    }

    pub fn set(&self, name: &[u8], app: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.backend.set(&self.key_of(name, app), value)
    }

    /// Sets the value of `name` to what `compute` makes of the current one,
    /// in one step of the storage (see [`Collection::update`]).
    pub fn update(
        &self,
        name: &[u8],
        app: &[u8],
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
    ) -> Result<Vec<u8>, StorageError> {
        self.backend.update(&self.key_of(name, app), compute)
    }

    pub fn remove(&self, name: &[u8], app: &[u8]) -> Result<(), StorageError> {
        self.backend.remove(&self.key_of(name, app))
    }

    pub fn set_expiry(&self, name: &[u8], app: &[u8], seconds: u64) -> Result<(), StorageError> {
        self.backend.set_expiry(&self.key_of(name, app), seconds)
    }

    /// The value of `name` in this compartment, unless `exclusions`
    /// excludes the name.
    pub fn resolve(
        &self,
        name: &[u8],
        app: &[u8],
        out: &mut Vec<VariableValue>,
        exclusions: &KeyExclusions,
    ) -> Result<(), StorageError> {
        if exclusions.excludes(name) {
            return Ok(());
        }
        self.backend.resolve_key(&self.key_of(name, app), out)
    }

    /// The values of this compartment whose name matches `regex`, or all
    /// of them without one (`SecRule IP`, `&IP`).
    pub fn resolve_names(
        &self,
        regex: Option<&Regex>,
        app: &[u8],
        out: &mut Vec<VariableValue>,
        exclusions: &KeyExclusions,
    ) -> Result<(), StorageError> {
        self.backend.resolve_names(&self.key_of(b"", app), regex, out, exclusions)
    }
}

pub struct Collections<'a> {
    pub global: CollectionBinding<'a>,
    pub ip: CollectionBinding<'a>,
    pub session: CollectionBinding<'a>,
    pub user: CollectionBinding<'a>,
    pub resource: CollectionBinding<'a>,
    pub tx: TxVariables,
}

impl<'a> Collections<'a> {
    /// The collections of a transaction; `storage` gives the storage of
    /// each persistent one.
    pub fn new(storage: impl Fn(Persistent) -> &'a dyn Collection) -> Self {
        let binding = |collection| CollectionBinding::new(storage(collection));
        Self {
            global: binding(Persistent::Global),
            ip: binding(Persistent::Ip),
            session: binding(Persistent::Session),
            user: binding(Persistent::User),
            resource: binding(Persistent::Resource),
            tx: TxVariables::default(),
        }
    }

    pub fn persistent(&self, collection: Persistent) -> &CollectionBinding<'a> {
        match collection {
            Persistent::Global => &self.global,
            Persistent::Ip => &self.ip,
            Persistent::Session => &self.session,
            Persistent::User => &self.user,
            Persistent::Resource => &self.resource,
        }
    }

    pub fn persistent_mut(&mut self, collection: Persistent) -> &mut CollectionBinding<'a> {
        match collection {
            Persistent::Global => &mut self.global,
            Persistent::Ip => &mut self.ip,
            Persistent::Session => &mut self.session,
            Persistent::User => &mut self.user,
            Persistent::Resource => &mut self.resource,
        }
    }
}
