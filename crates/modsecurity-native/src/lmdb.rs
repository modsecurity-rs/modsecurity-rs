//! LMDB: the environment of the persistent collections, its transactions
//! and cursors.
//!
//! The environment holds one unnamed database (`MDB_DUPSORT`, as
//! libmodsecurity opens it: the two can share a file). It is a
//! process singleton because LMDB requires it: an environment must not be
//! opened twice in one process. Transactions and cursors release their
//! handles when dropped; values borrowed from a transaction cannot outlive
//! it or a later write to it (the borrow checker enforces both).

use std::ffi::{CStr, c_int, c_uint};
use std::marker::PhantomData;
use std::ptr;
use std::sync::OnceLock;

use lmdb_master_sys as ffi;
use lmdb_master_sys::{MDB_dbi, MDB_env, MDB_txn, MDB_val};

/// An LMDB return code (0 for success, an `MDB_*` code or an errno).
pub type Code = c_int;

pub use lmdb_master_sys::{MDB_BAD_VALSIZE, MDB_MAP_FULL, MDB_NOTFOUND};

/// Whether `code` says that the file is damaged: LMDB's codes for that, and
/// those for a state it cannot be in with a good file (a page that is full,
/// a tree too deep), which is how it finds most of the damage.
pub fn is_damage(code: Code) -> bool {
    const DAMAGE: [Code; 8] = [
        ffi::MDB_CORRUPTED,
        ffi::MDB_PAGE_NOTFOUND,
        ffi::MDB_PANIC,
        ffi::MDB_INVALID,
        ffi::MDB_VERSION_MISMATCH,
        ffi::MDB_CURSOR_FULL,
        ffi::MDB_PAGE_FULL,
        ffi::MDB_INCOMPATIBLE,
    ];
    DAMAGE.contains(&code)
}

/// The size of the memory map, which is the largest the file can grow to:
/// 1 GiB (256 MiB where addresses have 32 bits). LMDB's default, 10 MiB,
/// fills up with a few tens of thousands of records. The file is sparse:
/// only the pages written take disk space.
pub const MAP_SIZE: usize = if usize::BITS >= 64 { 1 << 30 } else { 256 << 20 };

/// How many threads, of every process that has the file open, can read it:
/// each takes a slot of the lock file at its first read and keeps it until
/// it ends. LMDB's default, 126, is less than the workers of a server with
/// 64 cores that is being reloaded, the old ones and the new. (A lock file
/// in use keeps the number it was made with.)
const MAX_READERS: c_uint = 1024;

/// The pages of a map of `pages` that the records may not take: see
/// [`Txn::leaves_room`]. A 64th of the map (16 MiB of the 1 GiB), which
/// is also room for the list LMDB keeps of the pages a large sweep frees.
fn reserve(pages: usize) -> usize {
    (pages / 64).max(64)
}

/// The error of an LMDB call that returned `code`, if it is one.
fn check(code: Code) -> Result<(), Code> {
    if code == 0 { Ok(()) } else { Err(code) }
}

/// What LMDB says of a return code (`mdb_strerror`), e.g.
/// `MDB_MAP_FULL: Environment mapsize limit reached`.
pub fn error_text(code: Code) -> String {
    // SAFETY: mdb_strerror returns a static NUL-terminated string for any
    // code (LMDB's own, or strerror's for an errno).
    unsafe { CStr::from_ptr(ffi::mdb_strerror(code)) }.to_string_lossy().into_owned()
}

/// When what a commit wrote reaches the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flush {
    /// Before the commit returns (`fsync`): the file survives a power
    /// failure, and a writer waits for the disk at every commit
    /// (milliseconds).
    AtCommit,
    /// When the system writes its cache (`MDB_NOSYNC`). A process that
    /// dies loses nothing: the cache is the system's. A system that dies
    /// (power, a kernel crash) may leave a file LMDB cannot use, or
    /// crashes on: the file must not be opened again after that.
    LeftToTheSystem,
}

/// The open environment and its database.
pub struct Environment {
    env: *mut MDB_env,
    dbi: MDB_dbi,
}

// SAFETY: an LMDB environment handle may be used concurrently by several
// threads (each with its own transactions), and the dbi is a plain integer
// handle valid for the life of the environment; neither is modified after
// construction.
unsafe impl Send for Environment {}
// SAFETY: see above.
unsafe impl Sync for Environment {}

static SHARED: OnceLock<Result<Environment, Code>> = OnceLock::new();

impl Environment {
    /// The environment of the process: the one that `open` gives on first
    /// use, or the code it failed with (later calls get the same, and do
    /// not call `open`). It lives as long as the process.
    pub fn shared(open: impl FnOnce() -> Result<Environment, Code>) -> Result<&'static Environment, Code> {
        SHARED.get_or_init(open).as_ref().map_err(|&code| code)
    }

    /// The longest key, and the longest value (`MDB_DUPSORT` stores values
    /// as keys), the database takes (`mdb_env_get_maxkeysize`).
    pub fn max_key_size(&self) -> usize {
        // SAFETY: the environment is open.
        usize::try_from(unsafe { ffi::mdb_env_get_maxkeysize(self.env) }).unwrap_or(0)
    }

    /// Opens the environment at `path` (one file, `MDB_NOSUBDIR`) and its
    /// database, with a map of `map_size` bytes (a file already larger
    /// keeps its size).
    pub fn open(path: &CStr, map_size: usize, flush: Flush) -> Result<Environment, Code> {
        let flags = match flush {
            Flush::AtCommit => ffi::MDB_NOSUBDIR,
            Flush::LeftToTheSystem => ffi::MDB_NOSUBDIR | ffi::MDB_NOSYNC,
        };
        let mut env: *mut MDB_env = ptr::null_mut();
        let mut dbi: MDB_dbi = 0;

        // SAFETY: `env` is a valid out pointer.
        check(unsafe { ffi::mdb_env_create(&mut env) })?;
        // SAFETY: `env` was just created and is not open yet, which is
        // when the map size and the readers may be set; `path` is NUL
        // terminated.
        let opened = unsafe {
            check(ffi::mdb_env_set_mapsize(env, map_size))
                .and_then(|()| check(ffi::mdb_env_set_maxreaders(env, MAX_READERS)))
                .and_then(|()| check(ffi::mdb_env_open(env, path.as_ptr(), flags, 0o664)))
        };
        if let Err(code) = opened {
            // A failed open must be discarded with mdb_env_close.
            // SAFETY: `env` was created above and is not used afterwards.
            unsafe { ffi::mdb_env_close(env) };
            return Err(code);
        }
        // A process that ends leaves its slots taken: its environment is
        // not closed, and LMDB frees a slot when a thread ends, not when a
        // process does. The slots of the processes that are gone are freed
        // here, or the reloads of a server use them all up. (Not an error
        // of the open: a read that then finds no slot says so.)
        // SAFETY: `env` is open; the count of the freed slots may be null.
        unsafe { ffi::mdb_reader_check(env, ptr::null_mut()) };
        let mut txn: *mut MDB_txn = ptr::null_mut();
        // The database is opened in a transaction that is committed right
        // away; an environment without its database is not usable.
        // SAFETY: `env` is open; `txn` and `dbi` are valid out pointers. A
        // txn that began is ended exactly once: committed (which frees
        // it), or aborted when the database could not be opened.
        let rc = unsafe {
            match ffi::mdb_txn_begin(env, ptr::null_mut(), 0, &mut txn) {
                0 => match ffi::mdb_dbi_open(txn, ptr::null(), ffi::MDB_CREATE | ffi::MDB_DUPSORT, &mut dbi) {
                    0 => ffi::mdb_txn_commit(txn),
                    rc => {
                        ffi::mdb_txn_abort(txn);
                        rc
                    }
                },
                rc => rc,
            }
        };
        if rc != 0 {
            // SAFETY: `env` was opened above and is not used afterwards.
            unsafe { ffi::mdb_env_close(env) };
            return Err(rc);
        }
        Ok(Environment { env, dbi })
    }

    /// Reads every page the database and LMDB's list of free pages are
    /// made of. LMDB trusts what it reads: of a file that is damaged this
    /// gives an error, or the process dies here (a page past the end of the
    /// file is a SIGBUS), and not at some later request.
    pub fn read_through(&self) -> Result<(), Code> {
        /// The list of free pages is a database too, the first.
        const FREE_PAGES: MDB_dbi = 0;
        let mut txn = self.begin_read()?;
        for dbi in [FREE_PAGES, self.dbi] {
            txn.dbi = dbi;
            let mut cursor = txn.cursor()?;
            loop {
                match cursor.next() {
                    Ok(_) => {}
                    Err(MDB_NOTFOUND) => break,
                    Err(code) => return Err(code),
                }
            }
        }
        Ok(())
    }

    /// Begins a transaction that only reads.
    pub fn begin_read(&self) -> Result<Txn<'_>, Code> {
        self.begin(ffi::MDB_RDONLY)
    }

    /// Begins a transaction that writes: it waits for the one that is
    /// open, if any.
    pub fn begin_write(&self) -> Result<Txn<'_>, Code> {
        self.begin(0)
    }

    fn begin(&self, flags: c_uint) -> Result<Txn<'_>, Code> {
        let mut txn: *mut MDB_txn = ptr::null_mut();
        // SAFETY: the environment is open; `txn` is a valid out pointer.
        check(unsafe { ffi::mdb_txn_begin(self.env, ptr::null_mut(), flags, &mut txn) })?;
        Ok(Txn { ptr: txn, dbi: self.dbi, _env: PhantomData })
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        // SAFETY: opened by `open` and closed once; transactions and
        // cursors borrow the environment, so none is left.
        unsafe { ffi::mdb_env_close(self.env) };
    }
}

/// An `MDB_val` pointing at `s` (LMDB only reads it).
fn val(s: &[u8]) -> MDB_val {
    MDB_val { mv_size: s.len(), mv_data: s.as_ptr() as *mut _ }
}

fn empty_val() -> MDB_val {
    MDB_val { mv_size: 0, mv_data: ptr::null_mut() }
}

/// The bytes of a value returned by LMDB, borrowed for `'a`.
///
/// # Safety
/// `v` must come from LMDB within a transaction that stays open, and not
/// be written, for `'a`.
unsafe fn bytes<'a>(v: &MDB_val) -> &'a [u8] {
    if v.mv_size == 0 || v.mv_data.is_null() {
        return &[];
    }
    // SAFETY: guaranteed by the caller: LMDB values point at `mv_size`
    // readable bytes while their transaction lives unmodified.
    unsafe { std::slice::from_raw_parts(v.mv_data as *const u8, v.mv_size) }
}

/// A transaction, aborted on drop unless committed.
pub struct Txn<'env> {
    ptr: *mut MDB_txn,
    dbi: MDB_dbi,
    _env: PhantomData<&'env Environment>,
}

impl Txn<'_> {
    /// The first value of `key` (`mdb_get`), valid until the transaction
    /// is written or ends.
    pub fn get(&self, key: &[u8]) -> Result<&[u8], Code> {
        let mut k = val(key);
        let mut v = empty_val();
        // SAFETY: live txn, valid dbi; `k` points at `key`, `v` is an out
        // value.
        check(unsafe { ffi::mdb_get(self.ptr, self.dbi, &mut k, &mut v) })?;
        // SAFETY: `v` comes from this transaction, which `&self` keeps open
        // and unwritten (writes take `&mut self`).
        Ok(unsafe { bytes(&v) })
    }

    /// Deletes the pair `key` = `value` (`mdb_del`; with `MDB_DUPSORT`, the
    /// duplicate with that content).
    pub fn delete(&mut self, key: &[u8], value: &[u8]) -> Result<(), Code> {
        let (mut k, mut v) = (val(key), val(value));
        // SAFETY: live txn and dbi; LMDB only reads `k` and `v`.
        check(unsafe { ffi::mdb_del(self.ptr, self.dbi, &mut k, &mut v) })
    }

    /// Stores `value` under `key` (`mdb_put`, no flags).
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), Code> {
        let (mut k, mut v) = (val(key), val(value));
        // SAFETY: live txn and dbi; LMDB copies the bytes `k` and `v` point
        // at.
        check(unsafe { ffi::mdb_put(self.ptr, self.dbi, &mut k, &mut v, 0) })
    }

    /// Whether the database, as this transaction leaves it, leaves the map
    /// its reserve: the pages kept for the transactions that delete
    /// records. A map that is full to the last page has no room for
    /// those either (a delete copies the pages it changes, and merging
    /// two pages takes more), and so never has room again. A write that
    /// adds a record is to be given up when this says no.
    pub fn leaves_room(&self) -> Result<bool, Code> {
        let mut stat = std::mem::MaybeUninit::<ffi::MDB_stat>::zeroed();
        let mut info = std::mem::MaybeUninit::<ffi::MDB_envinfo>::zeroed();
        // SAFETY: live txn and dbi, and the environment of the txn; the
        // two structures are valid out parameters, which LMDB fills when
        // it returns 0 (and they are plain integers, valid when zeroed).
        let (stat, info) = unsafe {
            check(ffi::mdb_stat(self.ptr, self.dbi, stat.as_mut_ptr()))?;
            check(ffi::mdb_env_info(ffi::mdb_txn_env(self.ptr), info.as_mut_ptr()))?;
            (stat.assume_init(), info.assume_init())
        };
        let map = info.me_mapsize / (stat.ms_psize as usize).max(1);
        let used = stat.ms_branch_pages + stat.ms_leaf_pages + stat.ms_overflow_pages;
        Ok(used + reserve(map) <= map)
    }

    /// Commits the transaction (`mdb_txn_commit`); LMDB frees it whatever
    /// the result.
    pub fn commit(self) -> Result<(), Code> {
        let p = self.ptr;
        std::mem::forget(self);
        // SAFETY: `p` is a live transaction, not used after this call.
        check(unsafe { ffi::mdb_txn_commit(p) })
    }

    /// A cursor at the start of the database.
    pub fn cursor(&self) -> Result<Cursor<'_>, Code> {
        let mut ptr = ptr::null_mut();
        // SAFETY: live txn and dbi; `ptr` is a valid out pointer. Only a
        // successful open builds a Cursor.
        check(unsafe { ffi::mdb_cursor_open(self.ptr, self.dbi, &mut ptr) })?;
        Ok(Cursor { ptr, _txn: PhantomData })
    }
}

impl Drop for Txn<'_> {
    fn drop(&mut self) {
        // SAFETY: `ptr` is a live transaction (commit forgets `self`).
        unsafe { ffi::mdb_txn_abort(self.ptr) };
    }
}

/// A cursor, closed before its transaction can end (it borrows it).
pub struct Cursor<'txn> {
    ptr: *mut ffi::MDB_cursor,
    _txn: PhantomData<&'txn Txn<'txn>>,
}

impl Cursor<'_> {
    /// The next pair (`MDB_NEXT`), valid until the next cursor operation.
    #[allow(clippy::should_implement_trait)] // The items borrow the cursor.
    pub fn next(&mut self) -> Result<(&[u8], &[u8]), Code> {
        self.get(empty_val(), ffi::MDB_NEXT)
    }

    /// Moves to the first pair whose key is `from` or comes after it
    /// (`MDB_SET_RANGE`) and gives it, valid until the next cursor
    /// operation.
    pub fn seek(&mut self, from: &[u8]) -> Result<(&[u8], &[u8]), Code> {
        self.get(val(from), ffi::MDB_SET_RANGE)
    }

    /// `mdb_cursor_get` with `op`; `key` is what the operation looks for,
    /// when it looks for one.
    fn get(&mut self, mut key: MDB_val, op: ffi::MDB_cursor_op) -> Result<(&[u8], &[u8]), Code> {
        let mut data = empty_val();
        // SAFETY: the cursor and its transaction are live; `key` points at
        // nothing or at bytes the caller keeps alive for this call (LMDB
        // only reads them), and both values are valid out parameters. On
        // success LMDB makes them point at its own pages.
        check(unsafe { ffi::mdb_cursor_get(self.ptr, &mut key, &mut data, op) })?;
        // SAFETY: LMDB returned these values in the borrowed (read-only for
        // as long as the cursor borrows it) transaction; the mutable cursor
        // borrow prevents advancing while they are used.
        unsafe { Ok((bytes(&key), bytes(&data))) }
    }
}

impl Drop for Cursor<'_> {
    fn drop(&mut self) {
        // SAFETY: successfully opened, uniquely owned, and the borrowed
        // transaction is still open.
        unsafe { ffi::mdb_cursor_close(self.ptr) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    /// Writes `count` records of 400 bytes in transactions of a thousand;
    /// the code of the first failure.
    fn fill(env: &Environment, count: usize) -> Result<(), Code> {
        let record = [b'x'; 400];
        for batch in 0..count.div_ceil(1000) {
            let mut txn = env.begin_write()?;
            for i in 0..1000.min(count - batch * 1000) {
                txn.put(format!("{batch}-{i}").as_bytes(), &record)?;
            }
            txn.commit()?;
        }
        Ok(())
    }

    /// The file holds more than LMDB's default map size of 10 MiB, which a
    /// few tens of thousands of records fill.
    #[test]
    fn the_file_holds_more_than_lmdbs_default() {
        let dir = std::env::temp_dir().join(format!("msrs-lmdb-native-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| CString::new(dir.join(name).to_str().unwrap()).unwrap();

        let env = Environment::open(&path("large"), MAP_SIZE, Flush::AtCommit).unwrap();
        assert_eq!(fill(&env, 40_000), Ok(()));
        assert_eq!(env.begin_read().unwrap().get(b"39-999").unwrap(), &[b'x'; 400][..]);

        let env = Environment::open(&path("default"), 10 << 20, Flush::AtCommit).unwrap();
        assert_eq!(fill(&env, 40_000), Err(MDB_MAP_FULL));
        assert_eq!(error_text(MDB_MAP_FULL), "MDB_MAP_FULL: Environment mapsize limit reached");

        // As libmodsecurity opens it (`MDB_DUPSORT`), a value is no longer
        // than a key.
        assert_eq!(env.max_key_size(), 511);
        let mut txn = env.begin_write().unwrap();
        assert_eq!(txn.put(b"k", &[b'x'; 511]), Ok(()));
        assert_eq!(txn.put(b"l", &[b'x'; 512]), Err(MDB_BAD_VALSIZE));
        drop(txn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Set for [`reads_and_ends`]: the file it reads.
    const READ_BY_CHILD: &str = "MSRS_LMDB_READ_BY_CHILD";

    /// Run by [`a_process_that_ended_has_no_slot`] in a process of its own:
    /// reads the file, then ends as a worker of a server does, with its
    /// environment open and its thread not finished.
    #[test]
    #[ignore = "a process of another test"]
    fn reads_and_ends() {
        let Ok(path) = std::env::var(READ_BY_CHILD) else { return };
        let env = Environment::open(&CString::new(path).unwrap(), 2 << 20, Flush::LeftToTheSystem).unwrap();
        assert_eq!(env.begin_read().unwrap().get(b"no such key"), Err(MDB_NOTFOUND));
        std::process::exit(0);
    }

    /// The slots of the lock file that processes left when they ended are
    /// used again, while another process keeps the file open: they do not
    /// run out, however often a server is reloaded.
    #[test]
    fn a_process_that_ended_has_no_slot() {
        let dir = std::env::temp_dir().join(format!("msrs-lmdb-slots-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("collections").to_str().unwrap().to_string();
        let env = Environment::open(&CString::new(path.as_str()).unwrap(), 2 << 20, Flush::LeftToTheSystem).unwrap();
        for _ in 0..4 {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "lmdb::tests::reads_and_ends", "--ignored", "--quiet"])
                .env(READ_BY_CHILD, &path)
                .stdout(std::process::Stdio::null())
                .status();
            assert!(child.unwrap().success());
        }
        let mut info = std::mem::MaybeUninit::<ffi::MDB_envinfo>::zeroed();
        // SAFETY: the environment is open; the structure is a valid out
        // parameter of plain integers.
        let info = unsafe {
            assert_eq!(ffi::mdb_env_info(env.env, info.as_mut_ptr()), 0);
            info.assume_init()
        };
        assert_eq!((info.me_numreaders, info.me_maxreaders >= MAX_READERS), (1, true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A map that is full to the last page does not recover: deleting
    /// records frees no page, because the deletes that would (the ones
    /// that empty or merge a page) have no room themselves. With the
    /// reserve of `leaves_room` kept, large deletes go through and make
    /// room for writes.
    #[test]
    fn a_reserve_keeps_a_full_map_usable() {
        let dir = std::env::temp_dir().join(format!("msrs-lmdb-full-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| CString::new(dir.join(name).to_str().unwrap()).unwrap();
        let record = [b'x'; 100];
        let key = |n: usize| format!("key-{n:08}").into_bytes();
        let put = |env: &Environment, n: usize, with_reserve: bool| {
            let mut txn = env.begin_write()?;
            txn.put(&key(n), &record)?;
            if with_reserve && !txn.leaves_room()? {
                return Err(MDB_MAP_FULL);
            }
            txn.commit()
        };
        let delete = |env: &Environment, keys: std::ops::Range<usize>| {
            let mut txn = env.begin_write()?;
            keys.into_iter().try_for_each(|n| txn.delete(&key(n), &record))?;
            txn.commit()
        };

        let env = Environment::open(&path("to-the-last-page"), 2 << 20, Flush::LeftToTheSystem).unwrap();
        let count = (0..).find(|&n| put(&env, n, false).is_err()).unwrap();
        assert!(count > 10_000, "{count}");
        assert_eq!(delete(&env, 0..64), Err(MDB_MAP_FULL));
        // One at a time some go, and no page comes back.
        let deleted = (0..1000).filter(|&n| delete(&env, n..n + 1).is_ok()).count();
        assert!((1..1000).contains(&deleted), "{deleted}");
        assert_eq!(put(&env, count, false), Err(MDB_MAP_FULL));

        let env = Environment::open(&path("with-a-reserve"), 2 << 20, Flush::LeftToTheSystem).unwrap();
        let count = (0..).find(|&n| put(&env, n, true).is_err()).unwrap();
        assert!(count > 10_000, "{count}");
        assert_eq!(put(&env, count, true), Err(MDB_MAP_FULL));
        for batch in 0..10 {
            assert_eq!(delete(&env, batch * 64..batch * 64 + 64), Ok(()));
        }
        assert_eq!((0..500).try_for_each(|n| put(&env, count + n, true)), Ok(()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
