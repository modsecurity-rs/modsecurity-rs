//! A collection kept in a sorted key-value file that processes share: the
//! collection logic over a [`Store`] (LMDB or redb).
//!
//! The file holds each key with its `CollectionData::serialize` (value
//! and expiry). What is a collection's business, expiry and the values
//! a lookup gives, is here once; the backends only read and write the
//! file.
//!
//! An expired record is invisible to readers. A reader that meets some
//! deletes them; the others (a client seen once, with
//! `initcol:ip=%{REMOTE_ADDR}` and `expirevar`) are deleted by a sweep of
//! the whole file, which a write runs when this process has not swept for
//! [`Sweeps::INTERVAL`], or [`Sweeps::WHEN_FULL`] when the file is full.
#![cfg(any(feature = "lmdb", feature = "redb"))]

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::backend::collection_data::CollectionData;
use crate::{Collection, StorageError};
use modsecurity_native::regex::Regex;
use modsecurity_types::KeyExclusions;
use modsecurity_types::variable_value::VariableValue;

/// A sorted key-value file: what a backend does with it.
pub trait Store: Send + Sync {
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

    /// When this process sweeps the file. Every collection of the process
    /// shares the file, and so its schedule.
    fn sweeps(&self) -> &Mutex<Sweeps>;
}

/// When a process sweeps a file.
#[derive(Debug, Default)]
pub struct Sweeps {
    last: Option<Instant>,
}

impl Sweeps {
    pub const fn new() -> Self {
        Sweeps { last: None }
    }

    /// The time between two sweeps of a process.
    const INTERVAL: Duration = Duration::from_secs(300);
    /// ... when a write failed because the file is full (a file full of
    /// records that have not expired is not swept at every write).
    const WHEN_FULL: Duration = Duration::from_secs(10);

    /// Whether a sweep is due at `now` (the file being `full` or not); if
    /// so, it is counted as done.
    fn due_at(&mut self, now: Instant, full: bool) -> bool {
        let interval = if full { Self::WHEN_FULL } else { Self::INTERVAL };
        if self.last.is_some_and(|last| now.saturating_duration_since(last) < interval) {
            return false;
        }
        self.last = Some(now);
        true
    }
}

/// Whether a record has expired.
fn expired(data: &[u8]) -> bool {
    CollectionData::from_bytes(data).is_expired()
}

/// A collection called `name` in the file of `S`.
pub struct Stored<S> {
    name: String,
    /// What the keys of this collection start with in the file: its name
    /// and `::`. The five collections share the file, each in a keyspace
    /// of its own (`SESSION` 1.2.3.4 is not `IP` 1.2.3.4). The keys the
    /// collection is given and gives are without it.
    space: Vec<u8>,
    store: S,
}

impl<S: Store + Default> Stored<S> {
    pub fn new(name: &str) -> Self {
        Stored { name: name.to_string(), space: format!("{name}::").into_bytes(), store: S::default() }
    }
}

impl<S: Store> Stored<S> {
    /// The key of the file for the collection's `key`.
    fn in_space(&self, key: &[u8]) -> Vec<u8> {
        let mut stored = Vec::with_capacity(self.space.len() + key.len());
        stored.extend_from_slice(&self.space);
        stored.extend_from_slice(key);
        stored
    }

    /// Writes `key` with the record `build` makes of its previous one,
    /// sweeping the file first when it is time to. When the file is full,
    /// a sweep that deleted records makes room for one more try.
    fn replace(&self, key: &[u8], mut build: impl FnMut(CollectionData) -> CollectionData) -> Result<(), StorageError> {
        self.sweep_if_due(false);
        let key = self.in_space(key);
        let mut write = || {
            self.store.replace(&key, |previous| {
                build(previous.map(CollectionData::from_bytes).unwrap_or_default()).serialize()
            })
        };
        match write() {
            Err(error) if error.full && self.sweep_if_due(true) > 0 => write(),
            written => written,
        }
    }

    /// Deletes the expired records of the file when a sweep is due (the
    /// file being `full` or not); how many it deleted. Best effort: a
    /// sweep that fails is tried again at the next one.
    fn sweep_if_due(&self, full: bool) -> usize {
        if !self.store.sweeps().lock().unwrap_or_else(|e| e.into_inner()).due_at(Instant::now(), full) {
            return 0;
        }
        self.store.delete_where(b"", expired).unwrap_or(0)
    }

    /// Deletes `key` if its value has expired. Cleaning up is best
    /// effort: an entry that could not be deleted is found expired again.
    fn del_if_expired(&self, key: &[u8]) {
        let _ = self.store.delete(&self.in_space(key), |data| CollectionData::from_bytes(data).is_expired());
    }

    /// Calls `f(key, value)` for the entries whose key `selected` accepts,
    /// among those that start with `prefix`. Entries that have expired are
    /// left out, and those of `prefix` are deleted afterwards, in one
    /// transaction; entries without a value are left out.
    fn walk(
        &self,
        prefix: &[u8],
        selected: impl Fn(&[u8]) -> bool,
        mut f: impl FnMut(&[u8], &[u8]),
    ) -> Result<(), StorageError> {
        let mut found_expired = false;
        let prefix = self.in_space(prefix);
        self.store.walk(&prefix, |key, data| {
            let key = &key[self.space.len()..];
            if !selected(key) {
                return;
            }
            let record = CollectionData::from_bytes(data);
            if record.is_expired() {
                found_expired = true;
            } else if let Some(value) = &record.value {
                f(key, value);
            }
        })?;
        if found_expired {
            // Cleaning up is best effort, as in `del_if_expired`.
            let _ = self.store.delete_where(&prefix, expired);
        }
        Ok(())
    }
}

impl<S: Store> Collection for Stored<S> {
    fn store_or_update_first(&self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.replace(key, |mut record| {
            record.set_value(value);
            record
        })
    }

    fn update_first(
        &self,
        key: &[u8],
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
    ) -> Result<Vec<u8>, StorageError> {
        // One write transaction: one process writes at a time.
        let mut stored = Vec::new();
        self.replace(key, |mut record| {
            if record.is_expired() {
                record = CollectionData::default();
            }
            stored = compute(record.value.as_deref());
            record.set_value(&stored);
            record
        })?;
        Ok(stored)
    }

    fn del(&self, key: &[u8]) -> Result<(), StorageError> {
        self.store.delete(&self.in_space(key), |_| true)
    }

    fn set_expiry(&self, key: &[u8], expiry_seconds: u64) -> Result<(), StorageError> {
        self.replace(key, |mut record| {
            record.set_expiry(expiry_seconds);
            record
        })
    }

    fn resolve_first(&self, var: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        // The read transaction is over once `get` returns: an expired item
        // can be deleted then.
        match self.store.get(&self.in_space(var), CollectionData::from_bytes)? {
            Some(record) if record.is_expired() => {
                self.del_if_expired(var);
                Ok(None)
            }
            Some(record) => Ok(record.value),
            None => Ok(None),
        }
    }

    fn resolve_key(&self, key: &[u8], l: &mut Vec<VariableValue>, ke: &KeyExclusions) -> Result<(), StorageError> {
        let name = self.name.as_bytes();
        // The keys that start with `key`: `key` alone.
        self.walk(key, |k| k == key && !ke.to_omit(k), |k, d| l.push(VariableValue::with_collection(name, k, d)))
    }

    fn resolve_names(
        &self,
        prefix: &[u8],
        names: Option<&Regex>,
        l: &mut Vec<VariableValue>,
        ke: &KeyExclusions,
    ) -> Result<(), StorageError> {
        let name = self.name.as_bytes();
        let start = l.len();
        let selected = |k: &[u8]| names.is_none_or(|r| r.is_match(&k[prefix.len()..])) && !ke.to_omit(k);
        self.walk(prefix, selected, |k, d| l.push(VariableValue::with_collection(name, k, d)))?;
        l[start..].reverse();
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use modsecurity_native::regex::{Case, Lines};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A sweep is due at the first write, then once an interval has passed:
    /// a short one when the file is full.
    #[test]
    fn sweeps_are_due_once_an_interval() {
        let mut sweeps = Sweeps::new();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        assert!(sweeps.due_at(at(0), false));
        assert!(!sweeps.due_at(at(9), true));
        assert!(sweeps.due_at(at(10), true));
        assert!(!sweeps.due_at(at(309), false));
        assert!(sweeps.due_at(at(310), false));
    }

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

        /// The keys of the file, which are all in the space of `IP`,
        /// without it.
        fn keys(&self) -> Vec<Vec<u8>> {
            let data = self.data.lock().unwrap();
            data.keys().map(|k| k.strip_prefix(b"IP::").expect("in the space of IP").to_vec()).collect()
        }

        /// As if the last sweep was `seconds` ago.
        fn swept_ago(&self, seconds: u64) {
            self.sweeps.lock().unwrap().last = Some(Instant::now() - Duration::from_secs(seconds));
        }

        fn writes(&self) -> usize {
            self.writes.load(Ordering::Relaxed)
        }

        fn write(&self) {
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Store for Small {
        fn get<T>(&self, key: &[u8], read: impl FnOnce(&[u8]) -> T) -> Result<Option<T>, StorageError> {
            Ok(self.data.lock().unwrap().get(key).map(|d| read(d)))
        }

        fn replace(&self, key: &[u8], build: impl FnOnce(Option<&[u8]>) -> Vec<u8>) -> Result<(), StorageError> {
            self.write();
            let mut data = self.data.lock().unwrap();
            if !data.contains_key(key) && data.len() == self.capacity {
                return Err(StorageError::full("put", "full"));
            }
            let record = build(data.get(key).map(Vec::as_slice));
            data.insert(key.to_vec(), record);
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

        fn sweeps(&self) -> &Mutex<Sweeps> {
            &self.sweeps
        }
    }

    /// What a backend's `delete_where` does: the keys of the prefix that
    /// the test accepts go, in a file that other tests share (`p` makes
    /// the keys of this run unique).
    pub(crate) fn check_delete_where(store: &impl Store, p: &str) {
        let k = |s: &str| format!("{p}{s}").into_bytes();
        for (key, data) in [("a", "x"), ("b", "keep"), ("c", "x"), ("\u{ff}", "x"), ("~a", "x")] {
            store.replace(&k(key), |_| data.as_bytes().to_vec()).unwrap();
        }
        let prefix = k("");
        assert_eq!(store.delete_where(&prefix, |d| d == b"x"), Ok(4));
        let mut left = Vec::new();
        store.walk(&prefix, |key, _| left.push(key.to_vec())).unwrap();
        assert_eq!(left, [k("b")]);
        assert_eq!(store.delete_where(&prefix, |_| true), Ok(1));
    }

    fn stored(capacity: usize) -> Stored<Small> {
        Stored { name: "IP".to_string(), space: b"IP::".to_vec(), store: Small::new(capacity) }
    }

    /// A write sweeps the expired records of the whole file when a sweep is
    /// due, and only then.
    #[test]
    fn a_write_sweeps_when_it_is_time() {
        let c = stored(10);
        c.store_or_update_first(b"a", b"1").unwrap();
        c.store_or_update_first(b"b", b"2").unwrap();
        c.set_expiry(b"b", 0).unwrap();
        c.store_or_update_first(b"c", b"3").unwrap();
        assert_eq!(c.store.keys(), [b"a", b"b", b"c"], "not yet");
        c.store.swept_ago(300);
        c.store_or_update_first(b"d", b"4").unwrap();
        assert_eq!(c.store.keys(), [b"a", b"c", b"d"]);
    }

    /// A write to a full file sweeps it (when the last sweep is not too
    /// recent) and tries again if that made room.
    #[test]
    fn a_full_file_is_swept_to_make_room() {
        let c = stored(2);
        c.store_or_update_first(b"a", b"1").unwrap();
        c.store_or_update_first(b"b", b"2").unwrap();
        c.set_expiry(b"b", 0).unwrap();
        // The last sweep was the first write, just now.
        assert!(c.store_or_update_first(b"c", b"3").unwrap_err().full);
        c.store.swept_ago(10);
        c.store_or_update_first(b"c", b"3").unwrap();
        assert_eq!(c.store.keys(), [b"a", b"c"]);
        // Nothing has expired: no room is made, and no second try.
        c.store.swept_ago(10);
        let writes = c.store.writes();
        assert!(c.store_or_update_first(b"d", b"4").unwrap_err().full);
        assert_eq!(c.store.writes(), writes + 2, "the write and the sweep");
        assert_eq!(c.store.keys(), [b"a", b"c"]);
    }

    /// A walk that meets expired records deletes those of its prefix, in
    /// one write.
    #[test]
    fn a_walk_deletes_the_expired_records_it_meets() {
        let c = stored(10);
        for key in [&b"p::a"[..], b"p::b", b"p::c", b"q::a"] {
            c.store_or_update_first(key, b"v").unwrap();
            c.set_expiry(key, 0).unwrap();
        }
        c.store_or_update_first(b"p::b", b"live").unwrap();
        c.set_expiry(b"p::b", 1000).unwrap();
        let writes = c.store.writes();
        let mut l = Vec::new();
        c.resolve_key(b"p::", &mut l, &KeyExclusions::default()).unwrap();
        assert!(l.is_empty(), "p:: is a prefix, not a key");
        let selected = Regex::compile(b".", Case::Sensitive, Lines::Multi).unwrap();
        c.resolve_names(b"p::", Some(&selected), &mut l, &KeyExclusions::default()).unwrap();
        assert_eq!(l.iter().map(|v| v.value()).collect::<Vec<_>>(), [b"live"]);
        assert_eq!(c.store.writes(), writes + 1);
        assert_eq!(c.store.keys(), [&b"p::b"[..], b"q::a"]);
    }
}
