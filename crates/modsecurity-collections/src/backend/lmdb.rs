//! A storage in an LMDB file shared by processes.
//!
//! The file is `modsec-shared-collections` in the directory of
//! [`crate::set_data_dir_once`]. It is opened on first use and kept for the
//! whole process.
//!
//! # Whether the file is good
//!
//! LMDB trusts its file: one that is damaged gives errors, wrong records,
//! or kills the process that reads it, and the ones after it. So a file
//! next to it, `modsec-shared-collections-boot`, says whether it is good,
//! and a file that it does not vouch for is deleted, and an empty one
//! started ([`open_good`]). What is lost are counters and flags with an
//! expiry.
//!
//! It vouches for one boot of the system. A commit that waits for the disk
//! takes milliseconds, in the thread that serves the request: a server
//! that counts requests per client would be held to a few hundred requests
//! a second. So the file is opened without that wait ([`Flush`]) where the
//! system says which boot this is (Linux). What is written is then in the
//! system's cache: a process that dies loses nothing, and only a system
//! that dies (power, a kernel crash) can leave a file that LMDB cannot use.
//! The counters do not survive a restart of the system; they do survive
//! a restart or a reload of the server.
//!
//! And it vouches for a file that was read to its end: a process that opens
//! the file takes the word back first, reads all of it, and gives the word
//! again. A process that dies of the file has left no word, and the next
//! one starts a new file. An error at a later use takes the word back too.
#![cfg(feature = "lmdb")]

use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use modsecurity_native::lmdb::{
    Code, Environment, Flush, MAP_SIZE, MDB_BAD_VALSIZE, MDB_MAP_FULL, MDB_NOTFOUND, Txn, error_text, is_damage,
};

use crate::StorageError;
use crate::backend::sorted_file::{FileStorage, SortedFile, Sweeps, key_after};

/// The name of the file.
const FILE_NAME: &str = "modsec-shared-collections";

/// A storage in the LMDB file of the process.
pub type Lmdb = FileStorage<LmdbFile>;

/// The LMDB file of the process.
#[derive(Default)]
pub struct LmdbFile;

/// Where the file is, decided when it is first opened.
static PATH: OnceLock<PathBuf> = OnceLock::new();

/// `EIO`, for a failure the system gave no code for.
const EIO: Code = 5;

/// `path` with `suffix` after its name (LMDB's lock file is `-lock`).
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// What tells one boot of the system from another, if the system says.
fn boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        Some(id.trim().to_string()).filter(|id| !id.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    None
}

/// What the `-boot` file says where the system does not name its boot.
const ANY_BOOT: &str = "any boot";

/// Opens the file at `path` if it is good, and an empty one in its place if
/// not (see the module): when the file beside it (`-boot`) names another
/// boot than `boot` or none, when LMDB finds an error in it, and when
/// there is no file (LMDB's lock file, which may be left, is of the old
/// one). The processes that open the file at the same time do this one
/// after the other (a lock on the `-boot` file), so that none deletes the
/// file another just made.
///
/// Nothing here has to reach the disk: after a crash of the system the
/// boot is another one, whatever the `-boot` file then says.
fn open_good(path: &Path, boot: &str, map_size: usize, flush: Flush) -> Result<Environment, Code> {
    let mut marker = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(beside(path, "-boot"))
        .map_err(code_of)?;
    marker.lock().map_err(code_of)?;
    let mut good_in = String::new();
    // (A marker that is not text names no boot.)
    let good = marker.read_to_string(&mut good_in).is_ok() && good_in == boot && path.exists();
    marker.set_len(0).map_err(code_of)?;

    // A path with a NUL byte cannot be opened: the empty one fails too.
    let name = CString::new(path.as_os_str().as_encoded_bytes()).unwrap_or_default();
    let open = || {
        let environment = Environment::open(&name, map_size, flush)?;
        environment.read_through().map(|()| environment)
    };
    let kept = if good { open().ok() } else { None };
    let environment = match kept {
        Some(environment) => environment,
        None => {
            delete(path).map_err(code_of)?;
            open()?
        }
    };
    marker.rewind().and_then(|()| marker.write_all(boot.as_bytes())).map_err(code_of)?;
    Ok(environment)
}

/// Takes back the word for the file at `path`: the next process that opens
/// it starts a new one. (If that cannot be written, the next one finds the
/// error too.)
fn not_good(path: &Path) {
    let _ = std::fs::write(beside(path, "-boot"), "");
}

/// Deletes the file at `path` and LMDB's lock file, if they are there. (A
/// process that has them open goes on with them.)
fn delete(path: &Path) -> io::Result<()> {
    for file in [path.to_path_buf(), beside(path, "-lock")] {
        match std::fs::remove_file(file) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// The code of an error of the system, as LMDB gives them.
fn code_of(e: io::Error) -> Code {
    e.raw_os_error().unwrap_or(EIO)
}

/// The shared environment, opened on first use: without the wait for the
/// disk where the file can be kept to one boot (see the module).
fn environment() -> Result<&'static Environment, StorageError> {
    let path = PATH.get_or_init(|| crate::data_file(FILE_NAME));
    let open = || match boot_id() {
        Some(boot) => open_good(path, &boot, MAP_SIZE, Flush::LeftToTheSystem),
        None => open_good(path, ANY_BOOT, MAP_SIZE, Flush::AtCommit),
    };
    Environment::shared(open)
        .map_err(|code| StorageError::new("open", format!("{}: {}", path.display(), error_text(code))))
}

fn begin_read() -> Result<Txn<'static>, StorageError> {
    environment()?.begin_read().map_err(failed("begin"))
}

fn begin_write() -> Result<Txn<'static>, StorageError> {
    environment()?.begin_write().map_err(failed("begin"))
}

/// An error of LMDB in `operation`, in LMDB's words.
fn failed(operation: &'static str) -> impl Fn(Code) -> StorageError {
    move |code| match code {
        MDB_MAP_FULL => StorageError::full(operation, error_text(code)),
        code if is_damage(code) => {
            if let Some(path) = PATH.get() {
                not_good(path);
            }
            let cause = error_text(code);
            StorageError::new(operation, format!("{cause}; the next start or reload of the server makes a new file"))
        }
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

/// Deletes `pairs` (each a key with its data, as read in `txn`) and
/// commits; how many there were. Nothing is written for none.
fn delete_pairs(mut txn: Txn<'_>, pairs: &[(Vec<u8>, Vec<u8>)]) -> Result<usize, StorageError> {
    for (key, data) in pairs {
        txn.delete(key, data).map_err(failed("del"))?;
    }
    if !pairs.is_empty() {
        txn.commit().map_err(failed("commit"))?;
    }
    Ok(pairs.len())
}

/// Where the sweep of this process is.
static SWEEPS: std::sync::Mutex<Sweeps> = std::sync::Mutex::new(Sweeps::new());

impl SortedFile for LmdbFile {
    fn get<T>(&self, key: &[u8], read: impl FnOnce(&[u8]) -> T) -> Result<Option<T>, StorageError> {
        let txn = begin_read()?;
        found(txn.get(key).map(read))
        // The transaction is aborted when it is dropped (mdb_txn_abort).
    }

    fn replace(&self, key: &[u8], build: impl FnOnce(Option<&[u8]>) -> Vec<u8>) -> Result<(), StorageError> {
        let mut txn = begin_write()?;
        let previous = found(txn.get(key).map(<[u8]>::to_vec))?;
        if let Some(previous) = &previous {
            // Deletes the pair just read.
            txn.delete(key, previous).map_err(failed("del"))?;
        }
        let data = build(previous.as_deref());
        txn.put(key, &data).map_err(|code| match code {
            // The file is opened `MDB_DUPSORT`, as libmodsecurity opens it,
            // which limits the data to the size of a key.
            MDB_BAD_VALSIZE => StorageError::new(
                "put",
                format!(
                    "a record of {} bytes for a key of {}: longer than the {} bytes LMDB takes",
                    data.len(),
                    key.len(),
                    environment().map_or(0, Environment::max_key_size)
                ),
            ),
            code => failed("put")(code),
        })?;
        // A new entry is not added to a map that would be left without
        // its reserve: the sweep needs it to delete the expired ones.
        if previous.is_none() && !txn.leaves_room().map_err(failed("put"))? {
            return Err(failed("put")(MDB_MAP_FULL));
        }
        txn.commit().map_err(failed("commit"))
    }

    fn delete(&self, key: &[u8], when: impl FnOnce(&[u8]) -> bool) -> Result<(), StorageError> {
        let mut txn = begin_write()?;
        let Some(value) = found(txn.get(key).map(<[u8]>::to_vec))? else {
            return Ok(());
        };
        if when(&value) {
            // Deletes the pair just read.
            txn.delete(key, &value).map_err(failed("del"))?;
        }
        txn.commit().map_err(failed("commit"))
    }

    fn delete_among(
        &self,
        from: &[u8],
        limit: usize,
        mut doomed: impl FnMut(&[u8]) -> bool,
    ) -> Result<(usize, Option<Vec<u8>>), StorageError> {
        let txn = begin_write()?;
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
        Ok((delete_pairs(txn, &pairs)?, last))
    }

    fn sweeps(&self) -> &std::sync::Mutex<Sweeps> {
        &SWEEPS
    }

    fn walk(&self, prefix: &[u8], f: impl FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        each(&begin_read()?, prefix, f)
    }

    fn delete_where(&self, prefix: &[u8], mut doomed: impl FnMut(&[u8]) -> bool) -> Result<usize, StorageError> {
        let txn = begin_write()?;
        // The pairs are read first: a cursor cannot outlive a write.
        let mut pairs = Vec::new();
        each(&txn, prefix, |key, data| {
            if doomed(data) {
                pairs.push((key.to_vec(), data.to_vec()));
            }
        })?;
        delete_pairs(txn, &pairs)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Key;
    use crate::Storage;

    /// A directory for the files of one test.
    struct Files {
        directory: PathBuf,
        path: PathBuf,
    }

    impl Files {
        fn new(test: &str) -> Files {
            let directory = std::env::temp_dir().join(format!("msrs-lmdb-{test}-{}", std::process::id()));
            std::fs::create_dir_all(&directory).unwrap();
            Files { path: directory.join("collections"), directory }
        }

        fn open(&self, boot: &str) -> Environment {
            open_good(&self.path, boot, 16 << 20, Flush::LeftToTheSystem).unwrap()
        }

        fn marker(&self) -> PathBuf {
            beside(&self.path, "-boot")
        }

        /// Whether a process that opens the file finds the record that
        /// [`Files::fill`] wrote.
        fn has_records(&self, boot: &str) -> bool {
            let environment = self.open(boot);
            assert_eq!(std::fs::read_to_string(self.marker()).unwrap(), boot);
            environment.begin_read().unwrap().get(b"key 0000").is_ok()
        }

        /// A file of a thousand records of 400 bytes, good in `boot`.
        fn fill(&self, boot: &str) {
            let environment = self.open(boot);
            let mut txn = environment.begin_write().unwrap();
            for n in 0..1000 {
                txn.put(format!("key {n:04}").as_bytes(), &[b'x'; 400]).unwrap();
            }
            txn.commit().unwrap();
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    /// The file is kept while the boot is the one it was written in, and
    /// not in another boot, or when nothing says that it is good (a file
    /// of an earlier version; one that a process died of).
    #[test]
    fn a_file_is_good_when_its_marker_says_so() {
        let files = Files::new("boot");
        files.fill("boot-1");
        assert!(files.has_records("boot-1"));
        assert!(files.has_records("boot-1"));
        // (A shorter name, to see the marker is written anew.)
        assert!(!files.has_records("b2"));
        for marker in [None, Some(&b""[..]), Some(&[0xff, 0xfe])] {
            files.fill("b2");
            match marker {
                Some(content) => std::fs::write(files.marker(), content).unwrap(),
                None => std::fs::remove_file(files.marker()).unwrap(),
            }
            assert!(!files.has_records("b2"), "{marker:?}");
        }
    }

    /// A file LMDB finds an error in is replaced at once, and so is one
    /// that is gone, with the lock file it left.
    #[test]
    fn a_file_with_an_error_is_replaced() {
        let files = Files::new("error");
        let damage: [&dyn Fn(); 3] = [
            &|| std::fs::write(&files.path, [7; 100_000]).unwrap(),
            &|| std::fs::remove_file(&files.path).unwrap(),
            // Every page but the first two, which say where the rest is.
            &|| {
                let mut content = std::fs::read(&files.path).unwrap();
                content[8192..].fill(0);
                std::fs::write(&files.path, content).unwrap();
            },
        ];
        for (n, damage) in damage.iter().enumerate() {
            files.fill("boot");
            damage();
            assert!(!files.has_records("boot"), "{n}");
            files.fill("boot");
            assert!(files.has_records("boot"), "{n}");
        }
    }

    /// Set for [`opens_the_file`]: the file it opens.
    const OPENED_BY_CHILD: &str = "MSRS_LMDB_OPENED_BY_CHILD";

    /// Run by [`a_file_that_kills_is_replaced`] in a process of its own.
    #[test]
    #[ignore = "a process of another test"]
    fn opens_the_file() {
        let Some(path) = std::env::var_os(OPENED_BY_CHILD) else { return };
        open_good(Path::new(&path), "boot", 16 << 20, Flush::LeftToTheSystem).unwrap();
    }

    /// A file cut short kills the process that reads it (a page past its
    /// end), and one process only: the next one starts a new file.
    #[cfg(unix)]
    #[test]
    fn a_file_that_kills_is_replaced() {
        use std::os::unix::process::ExitStatusExt;
        let files = Files::new("cut");
        let open = || {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "backend::lmdb::tests::opens_the_file", "--ignored", "--quiet"])
                .env(OPENED_BY_CHILD, &files.path)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap()
        };
        files.fill("boot");
        assert!(open().success());
        let file = OpenOptions::new().write(true).open(&files.path).unwrap();
        file.set_len(file.metadata().unwrap().len() / 2).unwrap();
        assert!(open().signal().is_some());
        assert!(open().success());
        assert!(!files.has_records("boot"));
    }

    /// Linux says which boot this is, the same to every process.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_boot_has_an_id() {
        let id = boot_id().unwrap();
        assert_eq!(id.len(), 36, "{id}");
        assert_eq!(boot_id().unwrap(), id);
    }

    pub(crate) fn provider_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("msrs-lmdb-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = std::ffi::CString::new(dir.join("modsec-shared-collections").to_str().unwrap()).unwrap();
        // If another test already opened the default file, that one is
        // used; the keys below are unique to this test run.
        assert!(Environment::shared(|| Environment::open(&path, MAP_SIZE, Flush::LeftToTheSystem)).is_ok());
    }

    /// Opens the environment of this process at `path` (if none is open).
    pub(crate) fn open_at(path: &str) {
        let path = CString::new(path).unwrap();
        assert!(Environment::shared(|| Environment::open(&path, MAP_SIZE, Flush::LeftToTheSystem)).is_ok());
    }

    /// A key that is not there is nothing found; any other code of LMDB
    /// is a failure, with the operation and the code.
    #[test]
    fn a_missing_key_is_not_a_failure() {
        const CORRUPTED: &str =
            "MDB_CORRUPTED: Located page was wrong type; the next start or reload of the server makes a new file";
        assert_eq!(found(Ok(1)), Ok(Some(1)));
        assert_eq!(found::<u8>(Err(MDB_NOTFOUND)), Ok(None));
        let error = found::<u8>(Err(-30796)).unwrap_err();
        assert_eq!(error, StorageError::new("get", CORRUPTED));
        assert_eq!(error.to_string(), format!("get failed ({CORRUPTED})"));
    }

    /// The error of a damaged file takes its word back: the next process
    /// starts a new file.
    #[test]
    fn a_file_with_an_error_in_use_is_not_good() {
        let files = Files::new("in-use");
        files.fill("boot");
        not_good(&files.path);
        assert!(!files.has_records("boot"));
        // MDB_CURSOR_FULL, the one LMDB gives most often for damage.
        assert!(is_damage(-30787));
        assert!(!is_damage(MDB_MAP_FULL) && !is_damage(MDB_NOTFOUND) && !is_damage(MDB_BAD_VALSIZE));
    }

    #[test]
    fn delete_among() {
        provider_in_temp_dir();
        crate::backend::sorted_file::tests::check_delete_among(&LmdbFile, &format!("da{}-", std::process::id()));
    }

    #[test]
    fn delete_where() {
        provider_in_temp_dir();
        crate::backend::sorted_file::tests::check_delete_where(&LmdbFile, &format!("dw{}-", std::process::id()));
    }

    /// LMDB takes no value longer than 511 bytes in this file; the key is left
    /// as it was.
    #[test]
    fn a_record_that_is_too_long_is_refused() {
        provider_in_temp_dir();
        let c = Lmdb::new("visitors");
        let key = format!("long{}::a", std::process::id()).into_bytes();
        c.set(Key::of(&key), b"3", None).unwrap();
        let error = c.set(Key::of(&key), &[b'x'; 600], None).unwrap_err();
        assert_eq!(error.operation, "put");
        let record = 600 + br#"{"__value_":""}"#.len();
        let expected = format!(
            "a record of {record} bytes for a key of {}: longer than the 511 bytes LMDB takes",
            "visitors::".len() + key.len()
        );
        assert_eq!(error.cause, expected);
        assert_eq!(c.get(Key::of(&key)).unwrap(), Some(b"3".to_vec()));
        c.remove(Key::of(&key)).unwrap();
    }
}
