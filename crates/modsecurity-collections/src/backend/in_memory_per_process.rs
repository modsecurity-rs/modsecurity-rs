//! The in-memory collection backend, local to the process.
//!
//! The entries are kept sorted by key, as in the LMDB and redb files, so
//! every backend gives the values of a compartment in the same order. An
//! expired entry is invisible to readers. The reader that meets one
//! deletes it; keys nobody reads again (a client seen once, under
//! `initcol:ip=%{REMOTE_ADDR}` with `expirevar`) are deleted by a sweep
//! of the whole map, which a write that adds an entry runs once the map
//! has grown to twice what the last sweep left (and at least
//! `FIRST_SWEEP` entries): its cost is spread over the writes that
//! filled the map, a constant per write.

use std::collections::BTreeMap;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, SystemTime};

use crate::backend::collection_data::CollectionData;
use crate::{Collection, StorageError};

/// The number of entries at which the first sweep runs.
const FIRST_SWEEP: usize = 1024;

/// Process local collection: a sorted map guarded by a reader/writer lock.
/// Keys are bytes, compared exactly (see `compartment_key` for the case
/// of names).
#[derive(Default)]
pub struct InMemoryPerProcess(RwLock<Entries>);

struct Entries {
    map: BTreeMap<Vec<u8>, CollectionData>,
    /// The number of entries at which the next sweep runs.
    next_sweep: usize,
}

impl Default for Entries {
    fn default() -> Self {
        Entries { map: BTreeMap::new(), next_sweep: FIRST_SWEEP }
    }
}

impl Entries {
    /// The entry of `key`, added (without a value) if there is none; the map
    /// is swept first when it is time to.
    fn entry(&mut self, key: &[u8]) -> &mut CollectionData {
        if !self.map.contains_key(key) && self.map.len() + 1 >= self.next_sweep {
            let now = SystemTime::now();
            self.map.retain(|_, d| !d.is_expired_at(now));
            self.next_sweep = FIRST_SWEEP.max((self.map.len() + 1).saturating_mul(2));
        }
        self.map.entry(key.to_vec()).or_default()
    }
}

impl InMemoryPerProcess {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    /// The number of entries stored, live or expired.
    fn len(&self) -> usize {
        self.read().map.len()
    }

    fn write(&self) -> RwLockWriteGuard<'_, Entries> {
        self.0.write().unwrap_or_else(|e| e.into_inner())
    }

    fn read(&self) -> RwLockReadGuard<'_, Entries> {
        self.0.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Deletes the keys of `expired` that are still expired (a key may
    /// have been written again since it was seen), under one lock.
    fn purge(&self, expired: &[Vec<u8>]) {
        if expired.is_empty() {
            return;
        }
        let map = &mut self.write().map;
        for key in expired {
            if map.get(key).is_some_and(CollectionData::is_expired) {
                map.remove(key);
            }
        }
    }
}

impl Collection for InMemoryPerProcess {
    fn set(&self, key: &[u8], value: &[u8], timeout: Option<Duration>) -> Result<(), StorageError> {
        self.write().entry(key).set_value(value, timeout);
        Ok(())
    }

    fn update(
        &self,
        key: &[u8],
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, StorageError> {
        // Under the write lock from the read to the write.
        let mut entries = self.write();
        let d = entries.entry(key);
        if d.is_expired() {
            *d = CollectionData::default();
        }
        let value = compute(d.value.as_deref());
        d.set_value(&value, timeout);
        Ok(value)
    }

    fn remove(&self, key: &[u8]) -> Result<(), StorageError> {
        self.write().map.remove(key);
        Ok(())
    }

    fn set_expiry(&self, key: &[u8], expiry_seconds: u64, timeout: Option<Duration>) -> Result<(), StorageError> {
        // An expiry may be set for a key that has no value (yet).
        self.write().entry(key).set_expiry(expiry_seconds, timeout);
        Ok(())
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let found = self.read().map.get(key).cloned();
        match found {
            Some(d) if d.is_expired() => {
                self.purge(&[key.to_vec()]);
                Ok(None)
            }
            found => Ok(found.and_then(|d| d.value)),
        }
    }

    fn walk(&self, prefix: &[u8], visit: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        let mut expired = Vec::new();
        for (key, d) in self.read().map.range(prefix.to_vec()..).take_while(|(key, _)| key.starts_with(prefix)) {
            if d.is_expired() {
                expired.push(key.clone());
            } else if let Some(value) = &d.value {
                visit(key, value);
            }
        }
        self.purge(&expired);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_only_and_empty_values_remain_distinct() {
        let collection = InMemoryPerProcess::new();
        collection.set_expiry(b"key", 100, None).unwrap();
        assert_eq!(collection.get(b"key").unwrap(), None);
        collection.set(b"key", b"", None).unwrap();
        assert_eq!(collection.get(b"key").unwrap(), Some(Vec::new()));
        collection.set_expiry(b"key", 0, None).unwrap();
        assert_eq!(collection.get(b"key").unwrap(), None);
    }

    /// Keys that expire and are never read again are deleted by the writes
    /// that follow; live keys stay, and the sweeps keep the map within
    /// twice its live entries (or the first sweep's size).
    #[test]
    fn expired_keys_nobody_reads_are_swept() {
        let collection = InMemoryPerProcess::new();
        let key = |n: usize| format!("client-{n}::timeout").into_bytes();
        for n in 0..10 * FIRST_SWEEP {
            collection.set(&key(n), b"1", None).unwrap();
            // Expired at once: a time that has passed when it is read.
            collection.set_expiry(&key(n), 0, None).unwrap();
            assert!(collection.len() <= FIRST_SWEEP, "{n}: {}", collection.len());
        }

        // With live keys among them: the live ones stay, the map stays
        // within twice what is live (plus one sweep's worth of writes).
        let live = |n: usize| format!("live-{n}").into_bytes();
        for n in 0..3 * FIRST_SWEEP {
            collection.set(&live(n), b"live", None).unwrap();
            collection.set_expiry(&live(n), 1000, None).unwrap();
            collection.set(&key(n), b"1", None).unwrap();
            collection.set_expiry(&key(n), 0, None).unwrap();
        }
        assert!(collection.len() <= 2 * 3 * FIRST_SWEEP, "{}", collection.len());
        for n in 0..3 * FIRST_SWEEP {
            assert_eq!(collection.get(&live(n)).unwrap(), Some(b"live".to_vec()));
            assert_eq!(collection.get(&key(n)).unwrap(), None);
        }
        // The reads deleted the expired keys the sweeps had not reached.
        assert_eq!(collection.len(), 3 * FIRST_SWEEP);
    }
}
