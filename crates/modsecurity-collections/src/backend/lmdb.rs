//! The LMDB collection backend.
//!
//! Persistent collections (`IP`, `SESSION`, `USER`, `GLOBAL`, `RESOURCE`)
//! stored in an LMDB file shared by every process using the library:
//! `./modsec-shared-collections` (relative to the working directory).
//! Values are stored as `CollectionData::serialize` (value + expiry); the
//! collection logic is [`Stored`].
//!
//! The LMDB calls go through `modsecurity_native::lmdb`; the environment
//! and its database live for the whole process.
#![cfg(feature = "lmdb")]

use std::ffi::CStr;

use modsecurity_native::lmdb::{Code, Environment, MDB_NOTFOUND, Txn};

use crate::StorageError;
use crate::backend::stored::{Store, Stored};

/// The location of the shared collections file.
const SHARED_COLLECTIONS_PATH: &CStr = c"./modsec-shared-collections";

/// The code of a failure to open the environment.
const NO_ENVIRONMENT: Code = -1;

/// A collection stored in the shared LMDB database.
pub type Lmdb = Stored<LmdbStore>;

/// The shared LMDB database, as a [`Store`].
#[derive(Default)]
pub struct LmdbStore;

/// Begins an LMDB transaction, opening the shared environment on first
/// use; fails with the code [`NO_ENVIRONMENT`] when it could not be
/// opened.
fn txn_begin(read_only: bool) -> Result<Txn<'static>, StorageError> {
    let environment = Environment::shared(SHARED_COLLECTIONS_PATH).ok_or(failed("open")(NO_ENVIRONMENT))?;
    environment.begin(read_only).map_err(failed("begin"))
}

/// An error of LMDB in `operation`.
fn failed(operation: &'static str) -> impl Fn(Code) -> StorageError {
    move |code| StorageError::new(operation, format!("code {code}"))
}

/// What a lookup found: a key that is not there is `None`, not an error.
fn found<T>(looked_up: Result<T, Code>) -> Result<Option<T>, StorageError> {
    match looked_up {
        Ok(value) => Ok(Some(value)),
        Err(MDB_NOTFOUND) => Ok(None),
        Err(code) => Err(failed("get")(code)),
    }
}

impl Store for LmdbStore {
    fn get<T>(&self, key: &[u8], read: impl FnOnce(&[u8]) -> T) -> Result<Option<T>, StorageError> {
        let txn = txn_begin(true)?;
        found(txn.get(key).map(read))
        // The transaction is aborted when it is dropped (mdb_txn_abort).
    }

    fn replace(&self, key: &[u8], build: impl FnOnce(Option<&[u8]>) -> Vec<u8>) -> Result<(), StorageError> {
        let mut txn = txn_begin(false)?;
        let previous = found(txn.get(key).map(<[u8]>::to_vec))?;
        if let Some(previous) = &previous {
            // Deletes the pair just read.
            txn.del(key, previous).map_err(failed("del"))?;
        }
        txn.put(key, &build(previous.as_deref())).map_err(failed("put"))?;
        txn.commit().map_err(failed("commit"))
    }

    fn delete(&self, key: &[u8], when: impl FnOnce(&[u8]) -> bool) -> Result<(), StorageError> {
        let mut txn = txn_begin(false)?;
        let Some(value) = found(txn.get(key).map(<[u8]>::to_vec))? else {
            return Ok(());
        };
        if when(&value) {
            // Deletes the pair just read.
            txn.del(key, &value).map_err(failed("del"))?;
        }
        txn.commit().map_err(failed("commit"))
    }

    fn walk(&self, prefix: &[u8], mut f: impl FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        let txn = txn_begin(true)?;
        let mut cursor = txn.cursor().map_err(failed("cursor"))?;
        let mut first = true;
        loop {
            let entry =
                if std::mem::take(&mut first) && !prefix.is_empty() { cursor.seek(prefix) } else { cursor.next() };
            // The end of the database (or an entry that cannot be read).
            let Ok((key, data)) = entry else { break };
            if !key.starts_with(prefix) {
                break;
            }
            f(key, data);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Collection;
    use modsecurity_native::regex::{Case, Lines, Regex};
    use modsecurity_types::KeyExclusions;
    use modsecurity_types::variable_value::VariableValue;

    pub(in crate::backend) fn provider_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("msrs-lmdb-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = std::ffi::CString::new(dir.join("modsec-shared-collections").to_str().unwrap()).unwrap();
        // If another test already opened the default file, that one is
        // used; the keys below are unique to this test run.
        assert!(Environment::shared(&path).is_some());
    }

    /// Opens the environment of this process at `path` (if none is open).
    pub(in crate::backend) fn open_at(path: &str) {
        assert!(Environment::shared(&std::ffi::CString::new(path).unwrap()).is_some());
    }

    /// A key that is not there is nothing found; any other code of LMDB
    /// is a failure, with the operation and the code.
    #[test]
    fn a_missing_key_is_not_a_failure() {
        assert_eq!(found(Ok(1)), Ok(Some(1)));
        assert_eq!(found::<u8>(Err(MDB_NOTFOUND)), Ok(None));
        let error = found::<u8>(Err(-30796)).unwrap_err();
        assert_eq!(error, StorageError::new("get", "code -30796"));
        assert_eq!(error.to_string(), "get failed (code -30796)");
    }

    fn keys(l: &[VariableValue]) -> Vec<Vec<u8>> {
        l.iter().map(|v| v.key().to_vec()).collect()
    }

    #[test]
    fn store_resolve_expiry_regex() {
        provider_in_temp_dir();
        let p = format!(
            "t{}_{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
        );
        let k = |s: &str| format!("{}::{}", p, s).into_bytes();
        let c = Lmdb::new("IP");

        // store / update / resolve
        c.store_or_update_first(&k("a"), b"1").unwrap();
        assert_eq!(c.resolve_first(&k("a")).unwrap(), Some(b"1".to_vec()));
        c.store_or_update_first(&k("a"), b"2").unwrap();
        assert_eq!(c.resolve_first(&k("a")).unwrap(), Some(b"2".to_vec()));
        assert_eq!(c.resolve_first(&k("missing")).unwrap(), None);

        // expiry kept when the value is updated
        c.set_expiry(&k("a"), 100).unwrap();
        c.store_or_update_first(&k("a"), b"3").unwrap();
        assert_eq!(c.resolve_first(&k("a")).unwrap(), Some(b"3".to_vec()));

        // an expiry alone holds no value
        c.set_expiry(&k("noval"), 100).unwrap();
        assert_eq!(c.resolve_first(&k("noval")).unwrap(), None);

        // expired entries are not returned and get deleted
        c.store_or_update_first(&k("b"), b"old").unwrap();
        c.set_expiry(&k("b"), 0).unwrap();
        assert_eq!(c.resolve_first(&k("b")).unwrap(), None);

        // multi matches: the key alone, with the collection name
        c.store_or_update_first(&k("ab"), b"4").unwrap();
        let mut l = Vec::new();
        c.resolve_multi_matches(&k("a"), &mut l, &KeyExclusions::default()).unwrap();
        assert_eq!(keys(&l), vec![k("a")]);
        assert_eq!(l[0].key_with_collection(), [b"IP:".as_slice(), &k("a")].concat());
        assert_eq!(l[0].value(), b"3");

        let mut l = Vec::new();
        c.resolve_multi_matches(b"", &mut l, &KeyExclusions::default()).unwrap();
        assert!(keys(&l).contains(&k("ab")));

        // regular expression (case insensitive), in reverse key order
        let mut l = Vec::new();
        let prefix = format!("{p}::");
        c.resolve_regex(
            prefix.as_bytes(),
            &Regex::compile("^A".as_bytes(), Case::Insensitive, Lines::Multi).unwrap(),
            &mut l,
            &KeyExclusions::default(),
        )
        .unwrap();
        assert_eq!(keys(&l), vec![k("ab"), k("a")]);
        assert_eq!(l[0].key_with_collection(), [b"IP:".as_slice(), &k("ab")].concat());

        // delete
        c.del(&k("a")).unwrap();
        assert_eq!(c.resolve_first(&k("a")).unwrap(), None);
        c.del(&k("ab")).unwrap();
        c.del(&k("noval")).unwrap();
    }
}
