//! The collections of a transaction: `TX` and the persistent ones (`IP`,
//! `SESSION`, ...).
//!
//! Rules read both in the same way: [`TxVariables`](tx::TxVariables) and
//! [`CollectionBinding`](collections::CollectionBinding) have the same
//! `get`, `resolve` and `resolve_names`. They are two types because of who
//! owns the values. `TX` belongs to one transaction and goes away with it:
//! it takes no lock, cannot fail, and lends its values. A persistent
//! collection is shared by every transaction, thread and, in a file,
//! process: it is a storage (a [`Collection`], with its own locks, which
//! may fail and gives copies) of which a transaction uses one record, and
//! its values expire.
//!
//! The [`KeyExclusions`] of a variable (`!ARGS:foo`, `!ARGS:/regex/`) are
//! here too: the collections and the engine resolve keys with them.

// LMDB is called through the `modsecurity-native` crate.
#![forbid(unsafe_code)]

pub mod backend;
pub mod collections;
pub mod key_exclusions;
pub mod tx;

pub use key_exclusions::{KeyExclusion, KeyExclusions};

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use modsecurity_native::regex::Regex;

/// The directory of the file of the stored collections, once one is given.
static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Makes `dir` (`SecDataDir`) the directory of the file the stored
/// collections (LMDB, redb) share in this process, unless one was given
/// already: the file is opened once per process, on first use, so the
/// first directory given is the one. Without one the file is in the
/// working directory. A process with rule sets that name different
/// directories uses one of them.
pub fn use_data_dir(dir: &str) {
    if DATA_DIR.get().is_none() {
        let _ = DATA_DIR.set(PathBuf::from(dir));
    }
}

/// Where the file `name` of the stored collections is: in the directory
/// given to [`use_data_dir`], else in the working directory.
#[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // Used by the file backends.
pub(crate) fn data_file(name: &str) -> PathBuf {
    DATA_DIR.get().map_or_else(|| PathBuf::from("."), Clone::clone).join(name)
}

/// Builds the key of a value stored in one or two compartments:
/// `compartment::key` or `compartment::compartment2::key`.
///
/// The name of a variable ignores case, as in ModSecurity v2
/// (`setvar:ip.Score` is `IP:score`): it is stored in lower case. The
/// compartments (the record, `initcol:ip=...`, and the `SecWebAppId`) are
/// kept as they are: two session ids that differ in case are two
/// sessions. Every backend compares keys exactly.
pub fn compartment_key(key: &[u8], compartment: &[u8], app: &[u8]) -> Vec<u8> {
    let mut nkey = [compartment, b"::", app, b"::"].concat();
    nkey.extend(key.iter().map(u8::to_ascii_lowercase));
    nkey
}

/// Whether a lookup of several names gives `name`: `regex` matches it (any
/// name without one) and `exclusions` does not exclude it.
fn is_selected(name: &[u8], regex: Option<&Regex>, exclusions: &KeyExclusions) -> bool {
    regex.is_none_or(|r| r.is_match(name)) && !exclusions.excludes(name)
}

/// The storage behind a persistent collection failed: the operation that
/// did, and what the storage said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageError {
    pub operation: &'static str,
    pub cause: String,
    /// The storage is full: deleting records may make room.
    pub full: bool,
}

impl StorageError {
    pub fn new(operation: &'static str, cause: impl Into<String>) -> Self {
        StorageError { operation, cause: cause.into(), full: false }
    }

    /// A failure because the storage is full.
    pub fn full(operation: &'static str, cause: impl Into<String>) -> Self {
        StorageError { full: true, ..Self::new(operation, cause) }
    }
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed ({})", self.operation, self.cause)
    }
}

impl std::error::Error for StorageError {}

/// The storage of a persistent collection. A key that is not there is not
/// an error; a storage that cannot be read or written is.
///
/// A write gives the entry a `timeout` (`SecCollectionTimeout`): the
/// entry is gone when it has not been written again for that long, as it
/// is when the time `expirevar` gave it comes. Without one, the entry
/// stays until then or until it is removed.
pub trait Collection: Send + Sync {
    /// Sets the value of `key`, keeping its expiry.
    fn set(&self, key: &[u8], value: &[u8], timeout: Option<Duration>) -> Result<(), StorageError>;

    /// Sets the value of `key` to what `compute` makes of its current
    /// value, in one step that no other writer (thread or process) comes
    /// between: concurrent increments are all counted. The current value
    /// is the live one, `None` when the key has none or it has expired (an
    /// expired entry starts over, without its expiry); a live entry keeps
    /// its expiry. Returns the value stored.
    fn update(
        &self,
        key: &[u8],
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, StorageError>;

    fn remove(&self, key: &[u8]) -> Result<(), StorageError>;

    /// Makes `key` expire in `expiry_seconds` (`expirevar`).
    fn set_expiry(&self, key: &[u8], expiry_seconds: u64, timeout: Option<Duration>) -> Result<(), StorageError>;

    /// The live value of `key`.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;

    /// Calls `visit(key, value)` for the live values whose key starts with
    /// `prefix` (a compartment, see [`compartment_key`]), in the order of
    /// the keys. `visit` must not use the collection.
    fn walk(&self, prefix: &[u8], visit: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError>;
}

/// One of the persistent collections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Persistent {
    Global,
    Ip,
    Resource,
    Session,
    User,
}

impl Persistent {
    /// Every one, in the order of the enum: `ALL[c as usize]` is `c`.
    pub const ALL: [Persistent; 5] =
        [Persistent::Global, Persistent::Ip, Persistent::Resource, Persistent::Session, Persistent::User];

    /// The collection name (`IP`, ...).
    pub fn name(self) -> &'static str {
        match self {
            Persistent::Global => "GLOBAL",
            Persistent::Ip => "IP",
            Persistent::Resource => "RESOURCE",
            Persistent::Session => "SESSION",
            Persistent::User => "USER",
        }
    }

    /// The collection named `name`, ignoring case (`ip`, `IP`, `Ip`, ...).
    /// Every place that names a collection (targets, `setvar`, `initcol`,
    /// `expirevar`, Lua's `m.setvar`) reads it with this.
    pub fn parse(name: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|c| name.eq_ignore_ascii_case(c.name().as_bytes()))
    }
}

#[cfg(test)]
mod persistent_tests {
    use super::Persistent;

    #[test]
    fn all_is_in_the_order_of_the_enum() {
        assert!(Persistent::ALL.iter().enumerate().all(|(i, &c)| c as usize == i));
    }

    #[test]
    fn names_are_read_ignoring_case() {
        for name in ["ip", "IP", "Ip", "iP"] {
            assert_eq!(Persistent::parse(name.as_bytes()), Some(Persistent::Ip), "{name}");
        }
        assert_eq!(Persistent::parse(b"resource"), Some(Persistent::Resource));
        assert_eq!(Persistent::parse(b"Session"), Some(Persistent::Session));
        for name in ["tx", "ips", "", "i"] {
            assert_eq!(Persistent::parse(name.as_bytes()), None, "{name}");
        }
    }
}
