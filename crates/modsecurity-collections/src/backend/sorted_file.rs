//! A storage in a file that processes share, sorted by key.
//!
//! LMDB and redb read and write the file ([`SortedFile`]); what a storage
//! adds to that, that values expire, is here once ([`FileStorage`]). The
//! file has the [`Entry`] of each key.
//!
//! An expired entry is invisible to readers. A reader that meets some
//! deletes them; the others (of a client seen once) are deleted by the
//! writes, a few at a time: every [`Sweeps::EVERY`] writes of a process look at
//! the next [`Sweeps::LOOKED_AT`] entries of the file, in key order and
//! round again. The file is so swept at four times the rate it is written
//! to, in transactions that stay small: one that deletes the expired
//! entries of a large file needs as much room as the file has, and
//! stops every other writer for as long as it takes.
#![cfg(any(feature = "lmdb", feature = "redb"))]

use std::sync::Mutex;
use std::time::Duration;

use crate::backend::entry::Entry;
use crate::{Storage, StorageError};

/// A file of data under keys, sorted by key, with transactions.
pub trait SortedFile: Send + Sync {
    /// `read` of the data of `key`, in a read transaction; `None` when
    /// the key is not there.
    fn get<T>(&self, key: &[u8], read: impl FnOnce(&[u8]) -> T) -> Result<Option<T>, StorageError>;

    /// Writes `key` with the data `build` makes of its previous data (if
    /// any), in one write transaction. A failure leaves the key as it was.
    fn replace(&self, key: &[u8], build: impl FnOnce(Option<&[u8]>) -> Vec<u8>) -> Result<(), StorageError>;

    /// Deletes `key` if `when` accepts its data, in one write transaction.
    /// A key that is not there is not an error.
    fn delete(&self, key: &[u8], when: impl FnOnce(&[u8]) -> bool) -> Result<(), StorageError>;

    /// Calls `f(key, data)` for the keys that start with `prefix`, in
    /// order, in one read transaction. An entry that cannot be read ends
    /// the walk.
    fn walk(&self, prefix: &[u8], f: impl FnMut(&[u8], &[u8])) -> Result<(), StorageError>;

    /// Deletes the keys that start with `prefix` whose data `doomed`
    /// accepts, in one write transaction; how many it deleted.
    fn delete_where(&self, prefix: &[u8], doomed: impl FnMut(&[u8]) -> bool) -> Result<usize, StorageError>;

    /// Looks at the first `limit` keys from `from` on, in order, and
    /// deletes those whose data `doomed` accepts, in one write
    /// transaction. Gives how many it deleted and the key to go on from:
    /// `None` after the last key of the file.
    fn delete_among(
        &self,
        from: &[u8],
        limit: usize,
        doomed: impl FnMut(&[u8]) -> bool,
    ) -> Result<(usize, Option<Vec<u8>>), StorageError>;

    /// Where the sweep of this process is. Every storage of the process in
    /// the file shares it.
    fn sweeps(&self) -> &Mutex<Sweeps>;
}

/// The sweep of a file by a process: see the module.
#[derive(Debug, Default)]
pub struct Sweeps {
    /// The key the next step starts at.
    next: Vec<u8>,
    /// The writes since the last step.
    writes: usize,
}

impl Sweeps {
    pub const fn new() -> Self {
        Sweeps { next: Vec::new(), writes: 0 }
    }

    /// A step every so many writes ...
    const EVERY: usize = 16;
    /// ... looks at this many entries.
    const LOOKED_AT: usize = 64;
    /// When a write found the file full, this many steps at once.
    const STEPS_WHEN_FULL: usize = 16;
}

/// The smallest key after `key`.
pub(in crate::backend) fn key_after(key: &[u8]) -> Vec<u8> {
    [key, &[0]].concat()
}

/// Whether the entry in `data` has expired.
fn expired(data: &[u8]) -> bool {
    Entry::from_bytes(data).is_expired()
}

/// A storage in the file `F`, which it may share with others.
pub struct FileStorage<F> {
    /// What the keys of this storage start with in the file: its name and
    /// `::`. The storages of a file each have a keyspace of their own. The
    /// keys a storage is given and gives are without it.
    space: Vec<u8>,
    file: F,
}

impl<F: SortedFile + Default> FileStorage<F> {
    /// The storage called `name`.
    pub fn new(name: &str) -> Self {
        FileStorage { space: format!("{name}::").into_bytes(), file: F::default() }
    }
}

impl<F: SortedFile> FileStorage<F> {
    /// The key in the file for `key`.
    fn in_space(&self, key: &[u8]) -> Vec<u8> {
        let mut stored = Vec::with_capacity(self.space.len() + key.len());
        stored.extend_from_slice(&self.space);
        stored.extend_from_slice(key);
        stored
    }

    /// Makes `change` to the entry of `key` (an empty one if there is none),
    /// after a step of the sweep when one is due. When the file is full,
    /// a sweep that deleted entries makes room for one more try.
    fn change(&self, key: &[u8], mut change: impl FnMut(&mut Entry)) -> Result<(), StorageError> {
        self.sweep_when_due();
        let key = self.in_space(key);
        let mut write = || {
            self.file.replace(&key, |previous| {
                let mut entry = previous.map(Entry::from_bytes).unwrap_or_default();
                change(&mut entry);
                entry.to_bytes()
            })
        };
        match write() {
            Err(error) if error.full && self.make_room() > 0 => write(),
            written => written,
        }
    }

    /// One step of the sweep: deletes the expired entries among the next
    /// `limit` of the file; how many it deleted. A step that fails is
    /// made again by the next one.
    fn sweep(&self, limit: usize) -> Result<usize, StorageError> {
        let sweeps = || self.file.sweeps().lock().unwrap_or_else(|e| e.into_inner());
        let from = sweeps().next.clone();
        let (deleted, next) = self.file.delete_among(&from, limit, expired)?;
        // At the end of the file, from its start again.
        sweeps().next = next.unwrap_or_default();
        Ok(deleted)
    }

    /// A step of the sweep every [`Sweeps::EVERY`] writes. Best effort.
    fn sweep_when_due(&self) {
        {
            let mut sweeps = self.file.sweeps().lock().unwrap_or_else(|e| e.into_inner());
            sweeps.writes += 1;
            if sweeps.writes < Sweeps::EVERY {
                return;
            }
            sweeps.writes = 0;
        }
        let _ = self.sweep(Sweeps::LOOKED_AT);
    }

    /// Sweeps a part of a file that is full; how many entries it deleted.
    fn make_room(&self) -> usize {
        (0..Sweeps::STEPS_WHEN_FULL).map(|_| self.sweep(Sweeps::LOOKED_AT).unwrap_or(0)).sum()
    }
}

impl<F: SortedFile> Storage for FileStorage<F> {
    fn set(&self, key: &[u8], value: &[u8], timeout: Option<Duration>) -> Result<(), StorageError> {
        self.change(key, |entry| entry.set_value(value, timeout))
    }

    fn update(
        &self,
        key: &[u8],
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, StorageError> {
        // One write transaction: one process writes at a time.
        let mut stored = Vec::new();
        self.change(key, |entry| stored = entry.update(compute, timeout))?;
        Ok(stored)
    }

    fn remove(&self, key: &[u8]) -> Result<(), StorageError> {
        self.file.delete(&self.in_space(key), |_| true)
    }

    fn set_expiry(&self, key: &[u8], after: Duration, timeout: Option<Duration>) -> Result<(), StorageError> {
        self.change(key, |entry| entry.set_expiry(after, timeout))
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let key = self.in_space(key);
        match self.file.get(&key, Entry::from_bytes)? {
            Some(entry) if entry.is_expired() => {
                // Cleaning up is best effort: an entry that could not be
                // deleted is found expired again.
                let _ = self.file.delete(&key, expired);
                Ok(None)
            }
            found => Ok(found.and_then(|entry| entry.value)),
        }
    }

    fn walk(&self, prefix: &[u8], visit: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        let mut found_expired = false;
        let prefix = self.in_space(prefix);
        self.file.walk(&prefix, |key, data| {
            let entry = Entry::from_bytes(data);
            if entry.is_expired() {
                found_expired = true;
            } else if let Some(value) = &entry.value {
                visit(&key[self.space.len()..], value);
            }
        })?;
        if found_expired {
            // Best effort, as in `get`; in one transaction.
            let _ = self.file.delete_where(&prefix, expired);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A file of at most `capacity` keys, in memory; counts its write
    /// transactions.
    struct Small {
        data: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
        capacity: usize,
        sweeps: Mutex<Sweeps>,
        writes: AtomicUsize,
    }

    impl Small {
        fn new(capacity: usize) -> Self {
            Small { data: Mutex::default(), capacity, sweeps: Mutex::default(), writes: AtomicUsize::new(0) }
        }

        /// The keys of the file, which are all in the space of `visitors`,
        /// without it.
        fn keys(&self) -> Vec<Vec<u8>> {
            let data = self.data.lock().unwrap();
            data.keys().map(|k| k.strip_prefix(b"visitors::").expect("in the space of visitors").to_vec()).collect()
        }

        fn writes(&self) -> usize {
            self.writes.load(Ordering::Relaxed)
        }

        fn write(&self) {
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl SortedFile for Small {
        fn get<T>(&self, key: &[u8], read: impl FnOnce(&[u8]) -> T) -> Result<Option<T>, StorageError> {
            Ok(self.data.lock().unwrap().get(key).map(|d| read(d)))
        }

        fn replace(&self, key: &[u8], build: impl FnOnce(Option<&[u8]>) -> Vec<u8>) -> Result<(), StorageError> {
            self.write();
            let mut data = self.data.lock().unwrap();
            if !data.contains_key(key) && data.len() == self.capacity {
                return Err(StorageError::full("put", "full"));
            }
            let entry = build(data.get(key).map(Vec::as_slice));
            data.insert(key.to_vec(), entry);
            Ok(())
        }

        fn delete(&self, key: &[u8], when: impl FnOnce(&[u8]) -> bool) -> Result<(), StorageError> {
            self.write();
            let mut data = self.data.lock().unwrap();
            if data.get(key).is_some_and(|d| when(d)) {
                data.remove(key);
            }
            Ok(())
        }

        fn walk(&self, prefix: &[u8], mut f: impl FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
            for (key, data) in self.data.lock().unwrap().range(prefix.to_vec()..) {
                if !key.starts_with(prefix) {
                    break;
                }
                f(key, data);
            }
            Ok(())
        }

        fn delete_where(&self, prefix: &[u8], mut doomed: impl FnMut(&[u8]) -> bool) -> Result<usize, StorageError> {
            self.write();
            let mut data = self.data.lock().unwrap();
            let before = data.len();
            data.retain(|key, d| !(key.starts_with(prefix) && doomed(d)));
            Ok(before - data.len())
        }

        fn delete_among(
            &self,
            from: &[u8],
            limit: usize,
            mut doomed: impl FnMut(&[u8]) -> bool,
        ) -> Result<(usize, Option<Vec<u8>>), StorageError> {
            self.write();
            let mut data = self.data.lock().unwrap();
            let looked_at: Vec<_> =
                data.range(from.to_vec()..).take(limit).map(|(k, d)| (k.clone(), doomed(d))).collect();
            let next = (looked_at.len() == limit).then(|| key_after(&looked_at[limit - 1].0));
            let deleted = looked_at.iter().filter(|(key, doomed)| *doomed && data.remove(key).is_some()).count();
            Ok((deleted, next))
        }

        fn sweeps(&self) -> &Mutex<Sweeps> {
            &self.sweeps
        }
    }

    /// What a backend's `delete_among` does: of the keys it looks at, the
    /// ones the test accepts go, and it says where to go on. The file is
    /// one other tests share: `p` makes the keys of this run unique, and
    /// the walk stays among them.
    pub(crate) fn check_delete_among(file: &impl SortedFile, p: &str) {
        let k = |s: &str| format!("{p}{s}").into_bytes();
        for (key, data) in [("a", "x"), ("b", "keep"), ("c", "x"), ("d", "x"), ("e", "keep")] {
            file.replace(&k(key), |_| data.as_bytes().to_vec()).unwrap();
        }
        // a, b and c are looked at; d is next.
        assert_eq!(file.delete_among(&k(""), 3, |d| d == b"x"), Ok((2, Some(key_after(&k("c"))))));
        let (deleted, next) = file.delete_among(&key_after(&k("c")), 1, |d| d == b"x").unwrap();
        assert_eq!((deleted, next), (1, Some(key_after(&k("d")))));
        let mut left = Vec::new();
        file.walk(&k(""), |key, _| left.push(key.to_vec())).unwrap();
        assert_eq!(left, [k("b"), k("e")]);
        // Nothing to delete is not a failure.
        assert_eq!(file.delete_among(&k("b"), 1, |d| d == b"x"), Ok((0, Some(key_after(&k("b"))))));
        assert_eq!(file.delete_where(&k(""), |_| true), Ok(2));
    }

    /// What a backend's `delete_where` does: the keys of the prefix that
    /// the test accepts go, in a file that other tests share (`p` makes
    /// the keys of this run unique).
    pub(crate) fn check_delete_where(file: &impl SortedFile, p: &str) {
        let k = |s: &str| format!("{p}{s}").into_bytes();
        for (key, data) in [("a", "x"), ("b", "keep"), ("c", "x"), ("\u{ff}", "x"), ("~a", "x")] {
            file.replace(&k(key), |_| data.as_bytes().to_vec()).unwrap();
        }
        let prefix = k("");
        assert_eq!(file.delete_where(&prefix, |d| d == b"x"), Ok(4));
        let mut left = Vec::new();
        file.walk(&prefix, |key, _| left.push(key.to_vec())).unwrap();
        assert_eq!(left, [k("b")]);
        assert_eq!(file.delete_where(&prefix, |_| true), Ok(1));
    }

    fn storage(capacity: usize) -> FileStorage<Small> {
        FileStorage { space: b"visitors::".to_vec(), file: Small::new(capacity) }
    }

    /// The writes sweep the file: every 16th looks at the next 64 entries
    /// and deletes the expired ones, from the start again after the end.
    #[test]
    fn the_writes_sweep_the_file_a_part_at_a_time() {
        let c = storage(1000);
        let key = |n: usize| format!("k{n:03}").into_bytes();
        let add_expired = |n: usize| {
            let mut entry = Entry::with_value(b"v");
            entry.set_expiry(Duration::ZERO, None);
            c.file.replace(&c.in_space(&key(n)), |_| entry.to_bytes()).unwrap();
        };
        (0..100).for_each(add_expired);
        c.set(b"live", b"1", None).unwrap();
        assert_eq!(c.file.keys().len(), 101, "not yet");
        // The 16th write: the first 64 keys go.
        for _ in 0..15 {
            c.set(b"live", b"1", None).unwrap();
        }
        assert_eq!(c.file.keys().len(), 101 - 64);
        assert_eq!(c.file.keys()[0], key(64));
        // The next step reaches the end of the file (36 expired keys and
        // the live one), and the one after it starts again.
        for _ in 0..16 {
            c.set(b"live", b"1", None).unwrap();
        }
        assert_eq!(c.file.keys(), [b"live"]);
        add_expired(0);
        for _ in 0..16 {
            c.set(b"live", b"1", None).unwrap();
        }
        assert_eq!(c.file.keys(), [b"live"]);
    }

    /// A write to a full file sweeps a part of it, and tries again if that
    /// made room.
    #[test]
    fn a_full_file_is_swept_to_make_room() {
        let c = storage(2);
        c.set(b"a", b"1", None).unwrap();
        c.set(b"b", b"2", None).unwrap();
        c.set_expiry(b"b", Duration::ZERO, None).unwrap();
        c.set(b"c", b"3", None).unwrap();
        assert_eq!(c.file.keys(), [b"a", b"c"]);
        // Nothing has expired: no room is made, and no second try.
        let writes = c.file.writes();
        assert!(c.set(b"d", b"4", None).unwrap_err().full);
        assert_eq!(c.file.writes(), writes + 1 + Sweeps::STEPS_WHEN_FULL, "the write and the steps");
        assert_eq!(c.file.keys(), [b"a", b"c"]);
    }

    /// A walk that meets expired entries deletes those of its prefix, in
    /// one write.
    #[test]
    fn a_walk_deletes_the_expired_entries_it_meets() {
        let c = storage(10);
        for key in [&b"p::a"[..], b"p::b", b"p::c", b"q::a"] {
            c.set(key, b"v", None).unwrap();
            c.set_expiry(key, Duration::ZERO, None).unwrap();
        }
        c.set(b"p::b", b"live", None).unwrap();
        c.set_expiry(b"p::b", Duration::from_secs(1000), None).unwrap();
        let writes = c.file.writes();
        assert_eq!(c.get(b"p::").unwrap(), None, "p:: is a prefix, not a key");
        let mut seen = Vec::new();
        c.walk(b"p::", &mut |key, value| seen.push((key.to_vec(), value.to_vec()))).unwrap();
        assert_eq!(seen, [(b"p::b".to_vec(), b"live".to_vec())]);
        assert_eq!(c.file.writes(), writes + 1);
        assert_eq!(c.file.keys(), [&b"p::b"[..], b"q::a"]);
    }
}
