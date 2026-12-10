//! The LMDB collection backend.
//!
//! Persistent collections (`IP`, `SESSION`, `USER`, `GLOBAL`, `RESOURCE`)
//! stored in an LMDB file shared by every process using the library:
//! `modsec-shared-collections` in the directory of `SecDataDir`, else in
//! the working directory (see [`crate::use_data_dir`]).
//! Values are stored as `CollectionData::serialize` (value + expiry); the
//! collection logic is [`Stored`].
//!
//! The LMDB calls go through `modsecurity_native::lmdb`; the environment
//! and its database live for the whole process.
#![cfg(feature = "lmdb")]

use std::ffi::CString;
use std::path::PathBuf;
use std::sync::OnceLock;

use modsecurity_native::lmdb::{Code, Environment, MDB_BAD_VALSIZE, MDB_MAP_FULL, MDB_NOTFOUND, Txn, error_text};

use crate::StorageError;
use crate::backend::stored::{Store, Stored, Sweeps, key_after};

/// The name of the shared collections file.
const FILE_NAME: &str = "modsec-shared-collections";

/// A collection stored in the shared LMDB database.
pub type Lmdb = Stored<LmdbStore>;

/// The shared LMDB database, as a [`Store`].
#[derive(Default)]
pub struct LmdbStore;

/// Where the file is, decided when it is first opened.
static PATH: OnceLock<PathBuf> = OnceLock::new();

/// The shared environment, opened on first use.
fn environment() -> Result<&'static Environment, StorageError> {
    let path = PATH.get_or_init(|| crate::data_file(FILE_NAME));
    // A path with a NUL byte cannot be opened: the empty one fails too.
    Environment::shared(|| CString::new(path.as_os_str().as_encoded_bytes()).unwrap_or_default())
        .map_err(|code| StorageError::new("open", format!("{}: {}", path.display(), error_text(code))))
}

/// Begins an LMDB transaction.
fn txn_begin(read_only: bool) -> Result<Txn<'static>, StorageError> {
    environment()?.begin(read_only).map_err(failed("begin"))
}

/// An error of LMDB in `operation`, in LMDB's words.
fn failed(operation: &'static str) -> impl Fn(Code) -> StorageError {
    move |code| match code {
        MDB_MAP_FULL => StorageError::full(operation, error_text(code)),
        code => StorageError::new(operation, error_text(code)),
    }
}

/// Calls `f(key, data)` for the keys of `txn` that start with `prefix`, in
/// order. The end of the database, or an entry that cannot be read, ends
/// the walk.
fn each(txn: &Txn<'_>, prefix: &[u8], mut f: impl FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
    let mut cursor = txn.cursor().map_err(failed("cursor"))?;
    let mut first = true;
    loop {
        let entry = if std::mem::take(&mut first) && !prefix.is_empty() { cursor.seek(prefix) } else { cursor.next() };
        let Ok((key, data)) = entry else { break };
        if !key.starts_with(prefix) {
            break;
        }
        f(key, data);
    }
    Ok(())
}

/// What a lookup found: a key that is not there is `None`, not an error.
fn found<T>(looked_up: Result<T, Code>) -> Result<Option<T>, StorageError> {
    match looked_up {
        Ok(value) => Ok(Some(value)),
        Err(MDB_NOTFOUND) => Ok(None),
        Err(code) => Err(failed("get")(code)),
    }
}

/// Where the sweep of this process is.
static SWEEPS: std::sync::Mutex<Sweeps> = std::sync::Mutex::new(Sweeps::new());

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
        let record = build(previous.as_deref());
        txn.put(key, &record).map_err(|code| match code {
            // The file is opened `MDB_DUPSORT`, as libmodsecurity opens it,
            // which limits a record to the size of a key.
            MDB_BAD_VALSIZE => StorageError::new(
                "put",
                format!(
                    "a record of {} bytes for a key of {}: longer than the {} bytes LMDB takes",
                    record.len(),
                    key.len(),
                    environment().map_or(0, Environment::max_key_size)
                ),
            ),
            code => failed("put")(code),
        })?;
        // A new record is not added to a map that would be left without
        // its reserve: the sweep needs it to delete the expired ones.
        if previous.is_none() && !txn.leaves_room().map_err(failed("put"))? {
            return Err(failed("put")(MDB_MAP_FULL));
        }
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

    fn delete_among(
        &self,
        from: &[u8],
        limit: usize,
        mut doomed: impl FnMut(&[u8]) -> bool,
    ) -> Result<(usize, Option<Vec<u8>>), StorageError> {
        let mut txn = txn_begin(false)?;
        // The pairs are read first: a cursor cannot outlive a write.
        let mut pairs = Vec::new();
        let mut last = None;
        let mut looked_at = 0;
        {
            let mut cursor = txn.cursor().map_err(failed("cursor"))?;
            // LMDB does not look for an empty key: the first one is next.
            let mut entry = if from.is_empty() { cursor.next() } else { cursor.seek(from) };
            while let Ok((key, data)) = entry {
                looked_at += 1;
                if doomed(data) {
                    pairs.push((key.to_vec(), data.to_vec()));
                }
                if looked_at == limit {
                    last = Some(key_after(key));
                    break;
                }
                entry = cursor.next();
            }
        }
        for (key, data) in &pairs {
            txn.del(key, data).map_err(failed("del"))?;
        }
        if !pairs.is_empty() {
            txn.commit().map_err(failed("commit"))?;
        }
        Ok((pairs.len(), last))
    }

    fn sweeps(&self) -> &std::sync::Mutex<Sweeps> {
        &SWEEPS
    }

    fn walk(&self, prefix: &[u8], f: impl FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        each(&txn_begin(true)?, prefix, f)
    }

    fn delete_where(&self, prefix: &[u8], mut doomed: impl FnMut(&[u8]) -> bool) -> Result<usize, StorageError> {
        let mut txn = txn_begin(false)?;
        // The pairs are read first: a cursor cannot outlive a write.
        let mut pairs = Vec::new();
        each(&txn, prefix, |key, data| {
            if doomed(data) {
                pairs.push((key.to_vec(), data.to_vec()));
            }
        })?;
        for (key, data) in &pairs {
            txn.del(key, data).map_err(failed("del"))?;
        }
        if !pairs.is_empty() {
            txn.commit().map_err(failed("commit"))?;
        }
        Ok(pairs.len())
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
        assert!(Environment::shared(|| path).is_ok());
    }

    /// Opens the environment of this process at `path` (if none is open).
    pub(in crate::backend) fn open_at(path: &str) {
        assert!(Environment::shared(|| std::ffi::CString::new(path).unwrap()).is_ok());
    }

    /// A key that is not there is nothing found; any other code of LMDB
    /// is a failure, with the operation and the code.
    #[test]
    fn a_missing_key_is_not_a_failure() {
        assert_eq!(found(Ok(1)), Ok(Some(1)));
        assert_eq!(found::<u8>(Err(MDB_NOTFOUND)), Ok(None));
        let error = found::<u8>(Err(-30796)).unwrap_err();
        assert_eq!(error, StorageError::new("get", "MDB_CORRUPTED: Located page was wrong type"));
        assert_eq!(error.to_string(), "get failed (MDB_CORRUPTED: Located page was wrong type)");
    }

    #[test]
    fn delete_among() {
        provider_in_temp_dir();
        crate::backend::stored::tests::check_delete_among(&LmdbStore, &format!("da{}-", std::process::id()));
    }

    #[test]
    fn delete_where() {
        provider_in_temp_dir();
        crate::backend::stored::tests::check_delete_where(&LmdbStore, &format!("dw{}-", std::process::id()));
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
        c.set(&k("a"), b"1").unwrap();
        assert_eq!(c.get(&k("a")).unwrap(), Some(b"1".to_vec()));
        c.set(&k("a"), b"2").unwrap();
        assert_eq!(c.get(&k("a")).unwrap(), Some(b"2".to_vec()));
        assert_eq!(c.get(&k("missing")).unwrap(), None);

        // expiry kept when the value is updated
        c.set_expiry(&k("a"), 100).unwrap();
        c.set(&k("a"), b"3").unwrap();
        assert_eq!(c.get(&k("a")).unwrap(), Some(b"3".to_vec()));

        // an expiry alone holds no value
        c.set_expiry(&k("noval"), 100).unwrap();
        assert_eq!(c.get(&k("noval")).unwrap(), None);

        // expired entries are not returned and get deleted
        c.set(&k("b"), b"old").unwrap();
        c.set_expiry(&k("b"), 0).unwrap();
        assert_eq!(c.get(&k("b")).unwrap(), None);

        // multi matches: the key alone, with the collection name
        c.set(&k("ab"), b"4").unwrap();
        let mut l = Vec::new();
        c.resolve_key(&k("a"), &mut l).unwrap();
        assert_eq!(keys(&l), vec![k("a")]);
        assert_eq!(l[0].key_with_collection(), [b"IP:".as_slice(), &k("a")].concat());
        assert_eq!(l[0].value(), b"3");

        let mut l = Vec::new();
        c.resolve_names(format!("{p}::").as_bytes(), None, &mut l, &KeyExclusions::default()).unwrap();
        assert_eq!(keys(&l), vec![k("ab"), k("a")], "every name of the compartment");

        // regular expression (case insensitive), in reverse key order
        let mut l = Vec::new();
        let prefix = format!("{p}::");
        c.resolve_names(
            prefix.as_bytes(),
            Some(&Regex::compile("^A".as_bytes(), Case::Insensitive, Lines::Multi).unwrap()),
            &mut l,
            &KeyExclusions::default(),
        )
        .unwrap();
        assert_eq!(keys(&l), vec![k("ab"), k("a")]);
        assert_eq!(l[0].key_with_collection(), [b"IP:".as_slice(), &k("ab")].concat());

        // a value longer than a record can be (the key is left as it was)
        let long = vec![b'x'; 600];
        let error = c.set(&k("a"), &long).unwrap_err();
        assert_eq!(error.operation, "put");
        let record = 600 + br#"{"__expire_":0000000000,"__value_":""}"#.len();
        let expected = format!(
            "a record of {record} bytes for a key of {}: longer than the 511 bytes LMDB takes",
            "IP::".len() + k("a").len()
        );
        assert_eq!(error.cause, expected);
        assert_eq!(c.get(&k("a")).unwrap(), Some(b"3".to_vec()));

        // delete
        c.remove(&k("a")).unwrap();
        assert_eq!(c.get(&k("a")).unwrap(), None);
        c.remove(&k("ab")).unwrap();
        c.remove(&k("noval")).unwrap();
    }
}
