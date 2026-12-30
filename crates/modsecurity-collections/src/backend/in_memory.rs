//! A storage in memory, shared by the threads of the process.
//!
//! An expired entry is invisible to readers. The reader that meets one
//! deletes it; those nobody reads again (of a client seen once) are
//! deleted by a sweep of the whole map, which a write that adds an entry
//! runs once the map has grown to twice what the last sweep left (and at
//! least `FIRST_SWEEP` entries): its cost is spread over the writes that
//! filled the map, a constant per write.

use std::collections::BTreeMap;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, SystemTime};

use crate::backend::entry::Entry;
use crate::{Key, Storage, StorageError};

/// The number of entries at which the first sweep runs.
const FIRST_SWEEP: usize = 1024;

/// A storage in memory: a sorted map behind a lock.
#[derive(Default)]
pub struct InMemory(RwLock<Entries>);

struct Entries {
    map: BTreeMap<Vec<u8>, Entry>,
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
    fn entry(&mut self, key: Vec<u8>) -> &mut Entry {
        if !self.map.contains_key(&key) && self.map.len() + 1 >= self.next_sweep {
            let now = SystemTime::now();
            self.map.retain(|_, d| !d.is_expired_at(now));
            self.next_sweep = FIRST_SWEEP.max((self.map.len() + 1).saturating_mul(2));
        }
        self.map.entry(key).or_default()
    }
}

impl InMemory {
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
            if map.get(key).is_some_and(Entry::is_expired) {
                map.remove(key);
            }
        }
    }
}

impl Storage for InMemory {
    fn set(&self, key: Key<'_>, value: &[u8], timeout: Option<Duration>) -> Result<(), StorageError> {
        self.write().entry(key.joined()).set_value(value, timeout);
        Ok(())
    }

    fn update(
        &self,
        key: Key<'_>,
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, StorageError> {
        // Under the write lock from the read to the write.
        Ok(self.write().entry(key.joined()).update(compute, timeout))
    }

    fn remove(&self, key: Key<'_>) -> Result<(), StorageError> {
        self.write().map.remove(&key.joined());
        Ok(())
    }

    fn set_expiry(&self, key: Key<'_>, after: Duration, timeout: Option<Duration>) -> Result<(), StorageError> {
        // An expiry may be set for a key that has no value (yet).
        self.write().entry(key.joined()).set_expiry(after, timeout);
        Ok(())
    }

    fn get(&self, key: Key<'_>) -> Result<Option<Vec<u8>>, StorageError> {
        let key = key.joined();
        let found = self.read().map.get(&key).cloned();
        match found {
            Some(d) if d.is_expired() => {
                self.purge(&[key]);
                Ok(None)
            }
            found => Ok(found.and_then(|d| d.value)),
        }
    }

    fn walk(&self, group: &[u8], visit: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        let mut expired = Vec::new();
        for (key, d) in self.read().map.range(group.to_vec()..).take_while(|(key, _)| key.starts_with(group)) {
            if d.is_expired() {
                expired.push(key.clone());
            } else if let Some(value) = &d.value {
                visit(&key[group.len()..], value);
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
        let storage = InMemory::default();
        storage.set_expiry(Key::of(b"key"), Duration::from_secs(100), None).unwrap();
        assert_eq!(storage.get(Key::of(b"key")).unwrap(), None);
        storage.set(Key::of(b"key"), b"", None).unwrap();
        assert_eq!(storage.get(Key::of(b"key")).unwrap(), Some(Vec::new()));
        storage.set_expiry(Key::of(b"key"), Duration::ZERO, None).unwrap();
        assert_eq!(storage.get(Key::of(b"key")).unwrap(), None);
    }

    /// Keys that expire and are never read again are deleted by the writes
    /// that follow; live keys stay, and the sweeps keep the map within
    /// twice its live entries (or the first sweep's size).
    #[test]
    fn expired_keys_nobody_reads_are_swept() {
        let storage = InMemory::default();
        let key = |n: usize| format!("client-{n}::timeout").into_bytes();
        for n in 0..10 * FIRST_SWEEP {
            storage.set(Key::of(&key(n)), b"1", None).unwrap();
            // Expired at once: a time that has passed when it is read.
            storage.set_expiry(Key::of(&key(n)), Duration::ZERO, None).unwrap();
            assert!(storage.len() <= FIRST_SWEEP, "{n}: {}", storage.len());
        }

        // With live keys among them: the live ones stay, the map stays
        // within twice what is live (plus one sweep's worth of writes).
        let live = |n: usize| format!("live-{n}").into_bytes();
        for n in 0..3 * FIRST_SWEEP {
            storage.set(Key::of(&live(n)), b"live", None).unwrap();
            storage.set_expiry(Key::of(&live(n)), Duration::from_secs(1000), None).unwrap();
            storage.set(Key::of(&key(n)), b"1", None).unwrap();
            storage.set_expiry(Key::of(&key(n)), Duration::ZERO, None).unwrap();
        }
        assert!(storage.len() <= 2 * 3 * FIRST_SWEEP, "{}", storage.len());
        for n in 0..3 * FIRST_SWEEP {
            assert_eq!(storage.get(Key::of(&live(n))).unwrap(), Some(b"live".to_vec()));
            assert_eq!(storage.get(Key::of(&key(n))).unwrap(), None);
        }
        // The reads deleted the expired keys the sweeps had not reached.
        assert_eq!(storage.len(), 3 * FIRST_SWEEP);
    }
}
