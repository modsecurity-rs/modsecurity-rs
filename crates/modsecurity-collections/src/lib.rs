//! Values that expire, shared by the threads of a process or by processes.
//!
//! A [`Storage`] keeps values under keys: in memory, in memory that
//! processes share, or in an LMDB or redb file (see [`backend`]). It has its own locks, gives copies, and may
//! fail. A [`Record`] is the values of one thing in a storage (of an
//! address, of a session, ...), read and written by their names.

// LMDB is called through the `modsecurity-native` crate.
#![forbid(unsafe_code)]

pub mod backend;
mod record;
#[cfg(test)]
mod tests;

pub use record::Record;

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

/// The directory of the files of the storages, once one is given.
static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Makes `dir` the directory of the file that the storages of this process
/// share, unless one was given before: a process opens its file once, so
/// only the first directory counts. Without one the file is in the working
/// directory.
pub fn set_data_dir_once(dir: &str) {
    if DATA_DIR.get().is_none() {
        let _ = DATA_DIR.set(PathBuf::from(dir));
    }
}

/// The path of the file `name`: in the directory of
/// [`set_data_dir_once`], else in the working directory.
#[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // Used by the file backends.
pub(crate) fn data_file(name: &str) -> PathBuf {
    DATA_DIR.get().map_or_else(|| PathBuf::from("."), Clone::clone).join(name)
}

/// A storage failed: the operation that did, and what the storage said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageError {
    pub operation: &'static str,
    pub cause: String,
    /// The storage is full: deleting entries may make room.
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

/// The key of a value: its name in a group of values (the group is a
/// [`Record`], ...), which [`Storage::walk`] visits together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key<'a> {
    pub group: &'a [u8],
    pub name: &'a [u8],
}

impl Key<'_> {
    /// The group and the name after it, for a storage sorted by key. A
    /// group must not be the start of another one there.
    fn joined(&self) -> Vec<u8> {
        [self.group, self.name].concat()
    }
}

#[cfg(test)]
impl<'a> Key<'a> {
    /// The key `name` of the group without a name.
    fn of(name: &'a [u8]) -> Self {
        Key { group: b"", name }
    }
}

/// Values under keys, which may expire.
///
/// Keys are compared exactly. A key that is not there is not an error; a
/// storage that cannot be read or written is.
///
/// An entry can end at two times, and is gone at the first of them: the one
/// that [`set_expiry`](Self::set_expiry) gave it, and `timeout` after its
/// last write. Every write takes a `timeout`, which replaces the one before
/// it (`None`: no such end).
pub trait Storage: Send + Sync {
    /// Sets the value of `key`, keeping its expiry.
    fn set(&self, key: Key<'_>, value: &[u8], timeout: Option<Duration>) -> Result<(), StorageError>;

    /// Sets the value of `key` to what `compute` makes of its current
    /// value, in one step that no other writer (thread or process) comes
    /// between: concurrent increments are all counted. The current value
    /// is the live one, `None` when the key has none or it has expired (an
    /// expired entry starts over, without its expiry); a live entry keeps
    /// its expiry. Returns the value stored.
    fn update(
        &self,
        key: Key<'_>,
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, StorageError>;

    fn remove(&self, key: Key<'_>) -> Result<(), StorageError>;

    /// Makes `key` expire `after` this long, whether it has a value or not.
    fn set_expiry(&self, key: Key<'_>, after: Duration, timeout: Option<Duration>) -> Result<(), StorageError>;

    /// The live value of `key`.
    fn get(&self, key: Key<'_>) -> Result<Option<Vec<u8>>, StorageError>;

    /// Calls `visit(name, value)` for the live values of `group`, in the
    /// order of their names. `visit` must not use the storage.
    fn walk(&self, group: &[u8], visit: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError>;
}
