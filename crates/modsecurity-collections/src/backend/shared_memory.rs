//! A storage in memory that processes share.
//!
//! The memory is of a fixed size (a [`Zone`]). A storage that has no room
//! left drops the entry that was used least recently.
//!
//! # A process that dies
//!
//! A process can be killed at any instruction, and leave a list half
//! changed. The zone is therefore in [`PARTS`] parts, each with its lock,
//! its lists and its cells, and the lock says which process holds it. Who
//! waits for a lock of a process that is no more empties the part: its
//! entries are lost, and the other parts have nothing to do with it.
//!
//! # A part
//!
//! The words of a part are its header ([`LOCK`] and the ones after it), the
//! first cells of its lists, and its cells. A cell is 64 bytes. An entry has a cell of
//! its own (its times, its lengths, its place in the lists) and a chain of
//! cells with its data: the group, the name and the value. There are three
//! kinds of lists ([`List`]). The entries of a group are all in one part, so
//! that a walk needs one lock.
//!
//! Memory of zeros is a zone without entries, so a new zone takes memory
//! from the system as it is filled, and not before.
//!
//! Every word is an atomic: what another process writes there can make an
//! answer wrong, and cannot make this code undefined.
#![cfg(feature = "shared-memory")]

use std::hash::{BuildHasher, DefaultHasher, Hasher, RandomState};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::backend::entry::Entry;
use crate::{Key, Storage, StorageError};

/// The parts of a zone.
const PARTS: usize = 16;
/// The words of a cell, and of the headers of a zone and of a part.
const CELL: usize = 16;
/// The most bytes an entry can have: its group, its name and its value.
const LONGEST: usize = 4096;
/// How many cells a write looks at for an entry that has expired.
const SWEPT: usize = 4;
/// How long a lock is waited for. It is held for microseconds.
const PATIENCE: Duration = Duration::from_secs(1);

// The header of a part.
/// The process that holds the lock, or 0.
const LOCK: usize = 0;
/// The first of the cells that were freed.
const FREE: usize = 1;
/// How many cells were ever taken; the ones after them are new.
const TAKEN: usize = 2;
/// The entry used last: the first of [`List::Use`].
const RECENT: usize = 3;
/// The cell the sweep looked at last.
const SWEEP: usize = 4;

// A cell. The first two words are in every cell; one with data has it in
// the others.
/// The cell with the data that follows, or the next free one.
const NEXT: usize = 0;
/// 1 in the cell of an entry.
const IS_ENTRY: usize = 1;
const DATA: usize = 2;
const NAME_HASH: usize = 2;
const GROUP_HASH: usize = 3;
// 4 to 9: the lists.
/// Two words each: milliseconds since the epoch, 0 for no such time.
const EXPIRES_AT: usize = 10;
const TIMES_OUT_AT: usize = 12;
/// The length of the group (the high half) and of the name.
const KEY_LEN: usize = 14;
/// The length of the value and 1, or 0 for an entry without one.
const VALUE_LEN: usize = 15;

const DATA_BYTES: usize = (CELL - DATA) * size_of::<u32>();

/// A list of entries. It has the cell of the first; the entry before the
/// first is the last one. The number is where a cell has the entry before
/// it; the entry after it (0 at the end) is in the next word.
#[derive(Clone, Copy)]
enum List {
    /// The entries whose names have hashes that end alike.
    Name = 4,
    /// The entries whose groups have hashes that end alike.
    Group = 6,
    /// All, the one used last first.
    Use = 8,
}

/// Memory that processes share, for the storages in it.
#[derive(Clone, Copy)]
pub struct Zone {
    memory: &'static [AtomicU32],
}

impl Zone {
    /// The least memory for a zone, in bytes.
    pub const SMALLEST: usize = 1 << 19;

    /// The zone in `memory`, which must be all zeros or have been a zone
    /// before. `None`: it is less than [`Self::SMALLEST`].
    pub fn new(memory: &'static [AtomicU32]) -> Option<Self> {
        if size_of_val(memory) < Self::SMALLEST {
            return None;
        }
        // The first two words are the seed of the hashes: a client that
        // knows it could choose names that all fall in one list.
        for word in &memory[..2] {
            let seed = RandomState::new().hash_one(0) as u32 | 1;
            // One process gives it; the others find it there.
            let _ = word.compare_exchange(0, seed, Ordering::Relaxed, Ordering::Relaxed);
        }
        Some(Zone { memory })
    }

    /// Empties the parts that a process which died had locked. For a
    /// process that starts to use the zone, before it does: the number of
    /// a process that died is given to another one some day, which would
    /// then seem to hold the lock.
    pub fn recover(&self) {
        for part in (0..PARTS).map(|n| self.part(n)) {
            let holder = part.words[LOCK].load(Ordering::Relaxed);
            if holder != 0 && (holder == std::process::id() || is_dead(holder)) {
                drop(part.take_over(holder));
            }
        }
    }

    /// The storage called `name`. The storages of a zone do not share their
    /// keys.
    pub fn storage(self, name: &str) -> SharedMemory {
        SharedMemory { zone: self, space: format!("{name}::").into_bytes() }
    }

    fn part(&self, n: usize) -> Part {
        let size = (self.memory.len() - CELL) / PARTS;
        let words = &self.memory[CELL + n * size..][..size];
        // Two lists for every two cells, a short entry: one by name, one by
        // group.
        let cells = (size - CELL) / (CELL + 1);
        Part { words, lists: cells / 2, cells }
    }
}

/// Whether there is no process `id`, or only what is left of one until its
/// parent asks how it ended. (A master of nginx that reads a configuration
/// does that late.)
fn is_dead(id: u32) -> bool {
    let Some(pid) = i32::try_from(id).ok().and_then(rustix::process::Pid::from_raw) else { return true };
    if rustix::process::test_kill_process(pid) == Err(rustix::io::Errno::SRCH) {
        return true;
    }
    // Linux: `id (name) state ...`; the name can have any character.
    let stat = std::fs::read(format!("/proc/{id}/stat")).unwrap_or_default();
    stat.rsplit(|&b| b == b')').next().is_some_and(|rest| rest.starts_with(b" Z"))
}

/// One of the parts of a zone.
#[derive(Clone, Copy)]
struct Part {
    words: &'static [AtomicU32],
    /// How many lists by name there are, and by group.
    lists: usize,
    cells: usize,
}

impl Part {
    fn lock(self) -> Result<Locked, StorageError> {
        const SPINS: usize = 200;
        let me = std::process::id();
        let mut waiting_since = None;
        for tries in 0.. {
            let Err(holder) = self.words[LOCK].compare_exchange_weak(0, me, Ordering::Acquire, Ordering::Relaxed)
            else {
                return Ok(Locked(self));
            };
            if tries < SPINS {
                std::hint::spin_loop();
                continue;
            }
            if holder != 0
                && is_dead(holder)
                && let Some(locked) = self.take_over(holder)
            {
                return Ok(locked);
            }
            if waiting_since.get_or_insert_with(Instant::now).elapsed() > PATIENCE {
                return Err(StorageError::new("lock", format!("process {holder} holds a part of the zone")));
            }
            // The holder may be waiting for this processor.
            std::thread::yield_now();
        }
        unreachable!("the tries have no end")
    }

    /// Takes the lock from `holder`, which died with it, and empties the
    /// part. `None`: another process was faster.
    fn take_over(self, holder: u32) -> Option<Locked> {
        let me = std::process::id();
        self.words[LOCK].compare_exchange(holder, me, Ordering::Acquire, Ordering::Relaxed).ok()?;
        let locked = Locked(self);
        locked.clear();
        Some(locked)
    }
}

/// A part whose lock this process holds, until this is dropped.
struct Locked(Part);

impl Drop for Locked {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // The same as for a process that died.
            self.clear();
        }
        self.0.words[LOCK].store(0, Ordering::Release);
    }
}

impl Locked {
    fn get(&self, word: usize) -> u32 {
        self.0.words[word].load(Ordering::Relaxed)
    }

    fn set(&self, word: usize, value: u32) {
        self.0.words[word].store(value, Ordering::Relaxed);
    }

    /// Drops every entry.
    fn clear(&self) {
        for word in LOCK + 1..CELL + 2 * self.0.lists {
            self.set(word, 0);
        }
    }

    // ---- Cells: numbers from 1 on; 0 is none ----

    /// Where the word `field` of `cell` is.
    fn at(&self, cell: u32, field: usize) -> usize {
        CELL + 2 * self.0.lists + (cell as usize - 1) * CELL + field
    }

    fn field(&self, cell: u32, field: usize) -> u32 {
        self.get(self.at(cell, field))
    }

    fn set_field(&self, cell: u32, field: usize, value: u32) {
        self.set(self.at(cell, field), value);
    }

    /// A cell to use: one that was freed, else a new one, else one of the
    /// entry used least recently, which is dropped.
    fn take_cell(&self) -> u32 {
        let taken = self.get(TAKEN);
        let is_full = taken as usize == self.0.cells;
        if self.get(FREE) == 0 && is_full {
            // Not the entry that is written now: it is the first of the
            // list, and the longest one leaves room for others.
            self.remove(self.field(self.get(RECENT), List::Use as usize));
        }
        let mut cell = self.get(FREE);
        if cell != 0 {
            self.set(FREE, self.field(cell, NEXT));
        } else {
            cell = taken + 1;
            self.set(TAKEN, cell);
        }
        // (A new cell has what was there before the part was emptied.)
        self.set_field(cell, NEXT, 0);
        self.set_field(cell, IS_ENTRY, 0);
        cell
    }

    /// Frees `first` and the cells after it.
    fn free_cells(&self, first: u32) {
        let mut cell = first;
        while cell != 0 {
            let next = self.field(cell, NEXT);
            self.set_field(cell, IS_ENTRY, 0);
            self.set_field(cell, NEXT, self.get(FREE));
            self.set(FREE, cell);
            cell = next;
        }
    }

    // ---- Lists ----

    /// Where the first cell of `list` is, of the one that `entry` is in.
    fn first_of(&self, list: List, entry: u32) -> usize {
        match list {
            List::Name => self.names(self.field(entry, NAME_HASH)),
            List::Group => self.groups(self.field(entry, GROUP_HASH)),
            List::Use => RECENT,
        }
    }

    fn names(&self, hash: u32) -> usize {
        CELL + hash as usize % self.0.lists
    }

    fn groups(&self, hash: u32) -> usize {
        CELL + self.0.lists + hash as usize % self.0.lists
    }

    /// Makes `entry` the first of `list`.
    fn link(&self, list: List, entry: u32) {
        let (before, after) = (list as usize, list as usize + 1);
        let first_of = self.first_of(list, entry);
        let first = self.get(first_of);
        let last = if first == 0 { entry } else { self.field(first, before) };
        self.set_field(entry, before, last);
        self.set_field(entry, after, first);
        if first != 0 {
            self.set_field(first, before, entry);
        }
        self.set(first_of, entry);
    }

    fn unlink(&self, list: List, entry: u32) {
        let (before, after) = (list as usize, list as usize + 1);
        let first_of = self.first_of(list, entry);
        let (previous, next) = (self.field(entry, before), self.field(entry, after));
        if self.get(first_of) == entry {
            self.set(first_of, next);
        } else {
            self.set_field(previous, after, next);
        }
        // The next one, or the first when `entry` was the last.
        let follower = if next != 0 { next } else { self.get(first_of) };
        if follower != 0 {
            self.set_field(follower, before, previous);
        }
    }

    /// The entries of the list by name or by group whose first cell is at
    /// `first_of`.
    fn entries(&self, list: List, first_of: usize) -> impl Iterator<Item = u32> {
        let cell = |cell: u32| (cell != 0).then_some(cell);
        std::iter::successors(cell(self.get(first_of)), move |&entry| cell(self.field(entry, list as usize + 1)))
    }

    // ---- Entries ----

    /// The entry of `key`, and its data.
    fn find(&self, key: &Place) -> Option<(u32, Vec<u8>)> {
        self.entries(List::Name, self.names(key.name_hash))
            .filter(|&entry| {
                self.field(entry, NAME_HASH) == key.name_hash && self.field(entry, KEY_LEN) == key.lengths()
            })
            .map(|entry| (entry, self.data(entry)))
            .find(|(_, data)| data.starts_with(&key.key))
    }

    /// The lengths of the group, the name and (if there is one) the value.
    fn lengths(&self, entry: u32) -> (usize, usize, Option<usize>) {
        let key = self.field(entry, KEY_LEN) as usize;
        (key >> 16, key & 0xffff, (self.field(entry, VALUE_LEN) as usize).checked_sub(1))
    }

    fn data(&self, entry: u32) -> Vec<u8> {
        let (group, name, value) = self.lengths(entry);
        let len = group + name + value.unwrap_or(0);
        let mut data = Vec::with_capacity(len.next_multiple_of(DATA_BYTES));
        let mut cell = self.field(entry, NEXT);
        while data.len() < len {
            let words = self.at(cell, DATA)..self.at(cell, CELL);
            data.extend(words.flat_map(|word| self.get(word).to_ne_bytes()));
            cell = self.field(cell, NEXT);
        }
        data.truncate(len);
        data
    }

    /// Writes `data` to the cells after `entry`, with more or fewer of them
    /// as it needs.
    fn set_data(&self, entry: u32, data: &[u8]) {
        let mut last = entry;
        for part in data.chunks(DATA_BYTES) {
            let mut cell = self.field(last, NEXT);
            if cell == 0 {
                cell = self.take_cell();
                self.set_field(last, NEXT, cell);
            }
            for (n, bytes) in part.chunks(size_of::<u32>()).enumerate() {
                let mut word = [0; size_of::<u32>()];
                word[..bytes.len()].copy_from_slice(bytes);
                self.set_field(cell, DATA + n, u32::from_ne_bytes(word));
            }
            last = cell;
        }
        self.free_cells(self.field(last, NEXT));
        self.set_field(last, NEXT, 0);
    }

    fn time(&self, entry: u32, field: usize) -> Option<SystemTime> {
        let millis = u64::from(self.field(entry, field)) << 32 | u64::from(self.field(entry, field + 1));
        (millis != 0).then(|| UNIX_EPOCH + Duration::from_millis(millis))
    }

    fn set_time(&self, entry: u32, field: usize, time: Option<SystemTime>) {
        let millis = |time: SystemTime| time.duration_since(UNIX_EPOCH).map_or(1, |t| (t.as_millis() as u64).max(1));
        let millis = time.map_or(0, millis);
        self.set_field(entry, field, (millis >> 32) as u32);
        self.set_field(entry, field + 1, millis as u32);
    }

    /// The value and the times of `entry`, whose data is `data`.
    fn read(&self, entry: u32, mut data: Vec<u8>) -> Entry {
        let (group, name, value) = self.lengths(entry);
        Entry {
            value: value.map(|_| data.split_off(group + name)),
            expires_at: self.time(entry, EXPIRES_AT),
            times_out_at: self.time(entry, TIMES_OUT_AT),
        }
    }

    /// Writes `content` to `entry`, which is used now, or to a new entry.
    fn write(&self, entry: Option<u32>, key: &Place, content: &Entry) {
        let entry = entry.unwrap_or_else(|| {
            let entry = self.take_cell();
            self.set_field(entry, IS_ENTRY, 1);
            self.set_field(entry, NAME_HASH, key.name_hash);
            self.set_field(entry, GROUP_HASH, key.group_hash);
            self.set_field(entry, KEY_LEN, key.lengths());
            for list in [List::Name, List::Group, List::Use] {
                self.link(list, entry);
            }
            entry
        });
        self.use_now(entry);
        self.set_time(entry, EXPIRES_AT, content.expires_at);
        self.set_time(entry, TIMES_OUT_AT, content.times_out_at);
        self.set_field(entry, VALUE_LEN, content.value.as_ref().map_or(0, |value| value.len() as u32 + 1));
        self.set_data(entry, &[&key.key, content.value.as_deref().unwrap_or_default()].concat());
    }

    /// Makes `entry` the one used last.
    fn use_now(&self, entry: u32) {
        if self.get(RECENT) != entry {
            self.unlink(List::Use, entry);
            self.link(List::Use, entry);
        }
    }

    fn remove(&self, entry: u32) {
        for list in [List::Name, List::Group, List::Use] {
            self.unlink(list, entry);
        }
        self.free_cells(entry);
    }

    /// Looks at the next [`SWEPT`] cells, round and round, and drops the
    /// entries there that have expired: nobody may ask for them again, and
    /// a full part would drop live ones before them.
    fn sweep(&self) {
        let now = SystemTime::now();
        for _ in 0..SWEPT.min(self.get(TAKEN) as usize) {
            let cell = self.get(SWEEP) % self.get(TAKEN) + 1;
            self.set(SWEEP, cell);
            let past = |field| self.time(cell, field).is_some_and(|at| now >= at);
            if self.field(cell, IS_ENTRY) == 1 && (past(EXPIRES_AT) || past(TIMES_OUT_AT)) {
                self.remove(cell);
            }
        }
    }
}

/// Where the entry of a key is, or would be.
struct Place {
    part: Part,
    /// The group (after the name of the storage) and the name.
    key: Vec<u8>,
    group_len: usize,
    group_hash: u32,
    name_hash: u32,
}

impl Place {
    fn lengths(&self) -> u32 {
        (self.group_len << 16 | (self.key.len() - self.group_len)) as u32
    }
}

/// A storage in a [`Zone`].
pub struct SharedMemory {
    zone: Zone,
    /// What the groups of this storage start with in the zone: its name
    /// and `::`.
    space: Vec<u8>,
}

impl SharedMemory {
    /// `None`: the key is longer than an entry can be.
    fn place(&self, key: Key<'_>) -> Option<Place> {
        let group_len = self.space.len() + key.group.len();
        let key = [&self.space, key.group, key.name].concat();
        if key.len() > LONGEST {
            return None;
        }
        let mut hasher = DefaultHasher::new();
        for word in &self.zone.memory[..2] {
            hasher.write_u32(word.load(Ordering::Relaxed));
        }
        hasher.write(&key[..group_len]);
        let group_hash = hasher.finish();
        hasher.write(&key[group_len..]);
        let part = self.zone.part((group_hash >> 32) as usize % PARTS);
        Some(Place { part, key, group_len, group_hash: group_hash as u32, name_hash: hasher.finish() as u32 })
    }

    /// Makes `change` to the entry of `key` (an empty one if there is none).
    fn change(&self, key: Key<'_>, change: impl FnOnce(&mut Entry)) -> Result<(), StorageError> {
        let too_long = || StorageError::new("put", format!("a record longer than {LONGEST} bytes"));
        let key = self.place(key).ok_or_else(too_long)?;
        let part = key.part.lock()?;
        part.sweep();
        let (entry, mut content) = match part.find(&key) {
            Some((entry, data)) => (Some(entry), part.read(entry, data)),
            None => (None, Entry::default()),
        };
        change(&mut content);
        if key.key.len() + content.value.as_ref().map_or(0, Vec::len) > LONGEST {
            return Err(too_long());
        }
        part.write(entry, &key, &content);
        Ok(())
    }
}

impl Storage for SharedMemory {
    fn set(&self, key: Key<'_>, value: &[u8], timeout: Option<Duration>) -> Result<(), StorageError> {
        self.change(key, |entry| entry.set_value(value, timeout))
    }

    fn update(
        &self,
        key: Key<'_>,
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, StorageError> {
        // Under the lock from the read to the write.
        let mut stored = Vec::new();
        self.change(key, |entry| stored = entry.update(compute, timeout))?;
        Ok(stored)
    }

    fn remove(&self, key: Key<'_>) -> Result<(), StorageError> {
        let Some(key) = self.place(key) else { return Ok(()) };
        let part = key.part.lock()?;
        if let Some((entry, _)) = part.find(&key) {
            part.remove(entry);
        }
        Ok(())
    }

    fn set_expiry(&self, key: Key<'_>, after: Duration, timeout: Option<Duration>) -> Result<(), StorageError> {
        self.change(key, |entry| entry.set_expiry(after, timeout))
    }

    fn get(&self, key: Key<'_>) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(key) = self.place(key) else { return Ok(None) };
        let part = key.part.lock()?;
        let Some((entry, data)) = part.find(&key) else { return Ok(None) };
        let content = part.read(entry, data);
        if content.is_expired() {
            part.remove(entry);
            return Ok(None);
        }
        part.use_now(entry);
        Ok(content.value)
    }

    fn walk(&self, group: &[u8], visit: &mut dyn FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        let Some(group) = self.place(Key { group, name: b"" }) else { return Ok(()) };
        let mut found = Vec::new();
        {
            let part = group.part.lock()?;
            let list = part.groups(group.group_hash);
            let entries: Vec<_> =
                part.entries(List::Group, list).filter(|&e| part.field(e, GROUP_HASH) == group.group_hash).collect();
            for entry in entries {
                let data = part.data(entry);
                let (group_len, name_len, _) = part.lengths(entry);
                if group_len != group.group_len || !data.starts_with(&group.key) {
                    continue;
                }
                let name = data[group_len..][..name_len].to_vec();
                let content = part.read(entry, data);
                if content.is_expired() {
                    part.remove(entry);
                } else if let Some(value) = content.value {
                    part.use_now(entry);
                    found.push((name, value));
                }
            }
        }
        // The lock is free again: `visit` may take its time.
        found.sort_unstable();
        for (name, value) in &found {
            visit(name, value);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashSet;

    /// A zone of the least size, in memory of the process.
    pub(crate) fn zone() -> Zone {
        let memory = std::iter::repeat_with(|| AtomicU32::new(0)).take(Zone::SMALLEST / 4).collect::<Vec<_>>();
        Zone::new(memory.leak()).unwrap()
    }

    impl Zone {
        /// Checks that the lists and the cells of every part agree; how many
        /// entries there are.
        pub(crate) fn check(&self) -> usize {
            (0..PARTS).map(|n| self.part(n).lock().unwrap().check()).sum()
        }
    }

    impl Locked {
        fn check(&self) -> usize {
            // The cells of a list, whose entries must each name the one before.
            let list = |list: List, first_of: usize| -> Vec<u32> {
                let entries: Vec<_> = self.entries(list, first_of).take(self.0.cells + 1).collect();
                for (n, &entry) in entries.iter().enumerate() {
                    let previous = entries[n.checked_sub(1).unwrap_or(entries.len() - 1)];
                    assert_eq!(self.field(entry, list as usize), previous);
                    assert_eq!(self.field(entry, IS_ENTRY), 1);
                }
                entries
            };
            let used = list(List::Use, RECENT);
            let all: HashSet<u32> = used.iter().copied().collect();
            assert_eq!(all.len(), used.len(), "an entry twice");
            for (kind, first) in [(List::Name, CELL), (List::Group, CELL + self.0.lists)] {
                let found: Vec<u32> = (first..first + self.0.lists).flat_map(|at| list(kind, at)).collect();
                assert_eq!(found.len(), used.len());
                assert_eq!(found.into_iter().collect::<HashSet<_>>(), all);
            }
            // Every cell that was taken is of one entry, or free.
            let some = |cell: u32| (cell != 0).then_some(cell);
            let of = |first: u32| -> Vec<u32> {
                std::iter::successors(some(first), |&c| some(self.field(c, NEXT))).take(self.0.cells + 1).collect()
            };
            let mut cells = of(self.get(FREE));
            for &entry in &used {
                let (group, name, value) = self.lengths(entry);
                let own = of(entry);
                assert_eq!(own.len(), 1 + (group + name + value.unwrap_or(0)).div_ceil(DATA_BYTES));
                cells.extend(own);
            }
            assert_eq!(cells.len(), self.get(TAKEN) as usize);
            assert_eq!(cells.iter().collect::<HashSet<_>>().len(), cells.len(), "a cell twice");
            used.len()
        }
    }

    /// Everything a storage can be asked, at random, on a zone that fills
    /// up: the lists stay whole, and what is there is what was written.
    #[test]
    fn a_full_zone_stays_whole() {
        let zone = zone();
        let storage = zone.storage("visitors");
        let mut random = 1_u64;
        let mut below = |n: u64| {
            random = random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (random >> 33) % n
        };
        // A value says which key it is of.
        let value = |group: u64, name: u64, len: u64| format!("{group}/{name}/{}", "x".repeat(len as usize));
        for step in 0..60_000 {
            let (group, name) = (below(4000), below(4));
            let (g, n) = (format!("{group}::app::"), format!("n{name}"));
            let key = Key { group: g.as_bytes(), name: n.as_bytes() };
            match below(10) {
                0..5 => {
                    let len = if below(20) == 0 { below(4000) } else { below(150) };
                    storage.set(key, value(group, name, len).as_bytes(), None).unwrap();
                }
                5 => storage.set_expiry(key, Duration::from_secs(below(2) * 1000), None).unwrap(),
                6 => storage.remove(key).unwrap(),
                7 => storage
                    .walk(key.group, &mut |name, value| {
                        let start = format!("{group}/{}/", std::str::from_utf8(&name[1..]).unwrap());
                        assert!(value.starts_with(start.as_bytes()));
                    })
                    .unwrap(),
                _ => {
                    if let Some(found) = storage.get(key).unwrap() {
                        assert!(found.starts_with(value(group, name, 0).as_bytes()));
                    }
                }
            }
            if step % 2000 == 0 {
                zone.check();
            }
        }
        assert!(zone.check() > 1000);
        let full = (0..PARTS).all(|n| zone.part(n).words[TAKEN].load(Ordering::Relaxed) as usize == zone.part(n).cells);
        assert!(full, "the zone was not filled");
    }

    /// A zone without room drops the entries used least recently: one that
    /// is read or written stays.
    #[test]
    fn a_full_zone_drops_what_was_used_least_recently() {
        let storage = zone().storage("visitors");
        let ip = |n: usize| format!("client-{n}::app::").into_bytes();
        let [read, written, idle] = [&b"read"[..], b"written", b"idle"].map(Key::of);
        for key in [read, written, idle] {
            storage.set(key, b"1", None).unwrap();
        }
        for n in 0..20_000 {
            storage.set(Key { group: &ip(n), name: b"requests" }, b"1", None).unwrap();
            assert!(storage.get(read).unwrap().is_some(), "{n}");
            storage.set(written, b"2", None).unwrap();
        }
        assert_eq!(storage.get(written).unwrap().as_deref(), Some(&b"2"[..]));
        assert_eq!(storage.get(idle).unwrap(), None);
        assert_eq!(storage.get(Key { group: &ip(0), name: b"requests" }).unwrap(), None);
        assert!(storage.get(Key { group: &ip(19_999), name: b"requests" }).unwrap().is_some());
    }

    /// A zone with room answers as the storage in memory does, whatever it
    /// is asked, and in any order.
    #[test]
    fn it_answers_as_a_map_does() {
        use crate::backend::in_memory::InMemory;
        use rand::{Rng, SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(1);
        let zone = zone();
        let storages = ["ip", "session"].map(|name| (zone.storage(name), InMemory::default()));
        for step in 0..100_000 {
            let (zoned, model) = &storages[rng.random_range(0..2)];
            // Few keys, of which some are the start of others.
            let group = "g::".repeat(rng.random_range(0..40)).into_bytes();
            let name = "n".repeat(rng.random_range(0..4)).into_bytes();
            let key = Key { group: &group, name: &name };
            let timeout = [None, None, Some(Duration::from_secs(1000)), Some(Duration::ZERO)][rng.random_range(0..4)];
            // Every length around the ends of the first cells, and long ones.
            let len = if rng.random_ratio(1, 50) { rng.random_range(0..3000) } else { rng.random_range(0..180) };
            let value: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            match rng.random_range(0..12) {
                0..3 => {
                    zoned.set(key, &value, timeout).unwrap();
                    model.set(key, &value, timeout).unwrap();
                }
                3..6 => {
                    let mut add = |old: Option<&[u8]>| -> Vec<u8> {
                        let old = old.unwrap_or(b"none");
                        [&old[..old.len().min(200)], &value[..value.len().min(9)]].concat()
                    };
                    assert_eq!(zoned.update(key, &mut add, timeout), model.update(key, &mut add, timeout), "{step}");
                }
                6 => {
                    let after = Duration::from_secs([0, 1000, u64::MAX][rng.random_range(0..3)]);
                    zoned.set_expiry(key, after, timeout).unwrap();
                    model.set_expiry(key, after, timeout).unwrap();
                }
                7 => {
                    zoned.remove(key).unwrap();
                    model.remove(key).unwrap();
                }
                8 => {
                    let walk = |storage: &dyn Storage| {
                        let mut seen = Vec::new();
                        // (Of a group that is not the start of another: the
                        // model is sorted by the joined key.)
                        storage.walk(b"w::", &mut |n, v| seen.push((n.to_vec(), v.to_vec()))).unwrap();
                        seen
                    };
                    let key = Key { group: b"w::", name: &name };
                    zoned.set(key, &value, timeout).unwrap();
                    model.set(key, &value, timeout).unwrap();
                    assert_eq!(walk(zoned), walk(model), "{step}");
                }
                _ => assert_eq!(zoned.get(key), model.get(key), "{step}"),
            }
            if step % 1000 == 0 {
                zone.check();
            }
        }
    }

    /// A process that was killed is there until its parent has asked how it
    /// ended, which an nginx that reads a long configuration does late. It
    /// does not come back: nobody waits for that.
    #[test]
    fn a_process_that_ended_is_not_waited_for() {
        let zone = zone();
        let storage = zone.storage("visitors");
        let part = storage.place(Key::of(b"a")).unwrap().part;
        let mut child = std::process::Command::new("true").spawn().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        part.words[LOCK].store(child.id(), Ordering::Relaxed);
        let start = Instant::now();
        storage.set(Key::of(b"a"), b"1", None).unwrap();
        assert!(start.elapsed() < Duration::from_millis(100), "{:?}", start.elapsed());
        child.wait().unwrap();
    }

    /// Many more writers than processors, all of one counter (`GLOBAL`, or
    /// the address of an attacker): each write is counted, and none waits
    /// so long that it fails.
    #[test]
    fn a_crowd_at_one_counter() {
        let zone = zone();
        let storage = zone.storage("visitors");
        let (writers, writes) = (64, 5000);
        let slowest = std::thread::scope(|scope| {
            let writer = || {
                let mut slowest = Duration::ZERO;
                for _ in 0..writes {
                    let start = Instant::now();
                    let mut add = |n: Option<&[u8]>| {
                        let n = n.map_or(0, |n| std::str::from_utf8(n).unwrap().parse::<u64>().unwrap());
                        (n + 1).to_string().into_bytes()
                    };
                    storage.update(Key::of(b"requests"), &mut add, None).unwrap();
                    slowest = slowest.max(start.elapsed());
                }
                slowest
            };
            let writers: Vec<_> = (0..writers).map(|_| scope.spawn(writer)).collect();
            writers.into_iter().map(|writer| writer.join().unwrap()).max()
        });
        let count = storage.get(Key::of(b"requests")).unwrap().unwrap();
        assert_eq!(count, (writers * writes).to_string().into_bytes());
        println!("the slowest write: {slowest:?}");
    }

    /// Entries that expired go before live ones that are older: the writes
    /// find them.
    #[test]
    fn expired_entries_make_room() {
        let zone = zone();
        let storage = zone.storage("visitors");
        let key = |n: usize| format!("client-{n}").into_bytes();
        for n in 0..1000 {
            storage.set(Key { group: &key(n), name: b"blocked" }, b"1", None).unwrap();
        }
        for n in 1000..40_000 {
            storage.set(Key { group: &key(n), name: b"requests" }, b"1", None).unwrap();
            storage.set_expiry(Key { group: &key(n), name: b"requests" }, Duration::ZERO, None).unwrap();
        }
        assert!(zone.check() < 2000);
        for n in 0..1000 {
            assert!(storage.get(Key { group: &key(n), name: b"blocked" }).unwrap().is_some(), "{n}");
        }
    }

    #[test]
    fn a_record_that_is_too_long_is_refused() {
        let zone = zone();
        let storage = zone.storage("s");
        let key = Key { group: b"group", name: b"name" };
        let room = LONGEST - b"s::groupname".len();
        storage.set(key, &vec![b'x'; room], None).unwrap();
        let error = storage.set(key, &vec![b'y'; room + 1], None).unwrap_err();
        assert_eq!(error.to_string(), "put failed (a record longer than 4096 bytes)");
        assert_eq!(storage.get(key).unwrap(), Some(vec![b'x'; room]), "it is as it was");
        let long = vec![b'k'; LONGEST];
        assert!(storage.set(Key::of(&long), b"", None).is_err());
        assert_eq!(storage.get(Key::of(&long)).unwrap(), None);
        storage.remove(Key::of(&long)).unwrap();
        zone.check();
        assert!(Zone::new(Vec::new().leak()).is_none());
    }

    /// The number of a process that has ended.
    fn dead() -> u32 {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        child.id()
    }

    /// A part whose lock a dead process holds is emptied, and the others
    /// are as they were.
    #[test]
    fn the_part_of_a_dead_process_is_emptied() {
        let key = |n: usize| format!("client-{n}").into_bytes();
        for recovered in [false, true] {
            let zone = zone();
            let storage = zone.storage("visitors");
            let there = || (0..160).filter(|&n| storage.get(Key::of(&key(n))).unwrap().is_some()).count();
            // One group: all in one part, and one entry in another group.
            (0..160).for_each(|n| storage.set(Key::of(&key(n)), b"1", None).unwrap());
            let part = storage.place(Key::of(b"")).unwrap().part;
            let other = (0..)
                .map(|n| format!("group-{n}").into_bytes())
                .find(|group| {
                    storage.place(Key { group, name: b"" }).unwrap().part.words[0..].as_ptr() != part.words.as_ptr()
                })
                .unwrap();
            storage.set(Key { group: &other, name: b"a" }, b"1", None).unwrap();
            assert_eq!(there(), 160);
            // It died while it changed a list.
            part.words[LOCK].store(dead(), Ordering::Relaxed);
            part.words[RECENT].store(77, Ordering::Relaxed);
            part.words[FREE].store(78, Ordering::Relaxed);
            if recovered {
                zone.recover();
                assert_eq!(part.words[LOCK].load(Ordering::Relaxed), 0);
            }
            assert_eq!(there(), 0);
            assert_eq!(zone.check(), 1);
            assert!(storage.get(Key { group: &other, name: b"a" }).unwrap().is_some());
            // Its cells are used again, with what was in them.
            (0..160).rev().for_each(|n| storage.set(Key::of(&key(n)), b"1", None).unwrap());
            assert_eq!((there(), zone.check()), (160, 161));
        }
    }

    /// A lock that a live process does not give back is an error, and not a
    /// server that stands still.
    #[test]
    fn a_lock_is_not_waited_for_without_end() {
        let zone = zone();
        let storage = zone.storage("visitors");
        let _held = storage.place(Key::of(b"a")).unwrap().part.lock().unwrap();
        let error = storage.set(Key::of(b"b"), b"1", None).unwrap_err();
        assert_eq!(error.operation, "lock");
    }

    /// A panic while an entry is changed empties the part and frees it.
    #[test]
    fn a_panic_leaves_no_lock() {
        let zone = zone();
        let storage = zone.storage("visitors");
        storage.set(Key::of(b"a"), b"1", None).unwrap();
        let panics =
            std::panic::AssertUnwindSafe(|| storage.update(Key::of(b"a"), &mut |_| panic!("in the test"), None));
        assert!(std::panic::catch_unwind(panics).is_err());
        assert_eq!(zone.check(), 0);
        storage.set(Key::of(b"a"), b"1", None).unwrap();
    }

    const VICTIM: &str = "MSRS_ZONE_VICTIM";

    /// Run by the test below: writes until it is killed.
    #[test]
    #[ignore = "a process of another test"]
    fn writes_until_killed() {
        let Ok(path) = std::env::var(VICTIM) else { return };
        let zone = Zone::new(modsecurity_native::testing::shared_words(path.as_ref(), Zone::SMALLEST / 4)).unwrap();
        zone.recover();
        let storage = zone.storage("visitors");
        let mut n = std::process::id() as usize;
        // (Not for ever, if the test that kills it is itself killed.)
        let end = Instant::now() + Duration::from_secs(60);
        while Instant::now() < end {
            n += 1;
            let group = format!("client-{}", n * 7919 % 9000).into_bytes();
            let key = Key { group: &group, name: b"requests" };
            storage.set(key, &vec![b'x'; n % 300], None).unwrap();
            storage.set_expiry(key, Duration::from_secs(n as u64 % 3), None).unwrap();
            storage.get(key).unwrap();
        }
    }

    /// Processes that are killed while they write: the others go on, and
    /// the zone stays whole.
    #[test]
    fn processes_that_are_killed_leave_the_zone_whole() {
        let path = std::env::temp_dir().join(format!("msrs-zone-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let zone = Zone::new(modsecurity_native::testing::shared_words(&path, Zone::SMALLEST / 4)).unwrap();
        let spawn = || {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "backend::shared_memory::tests::writes_until_killed", "--ignored", "--quiet"])
                .env(VICTIM, &path)
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let kills: u64 = std::env::var("ZONE_KILLS").map_or(40, |n| n.parse().unwrap());
        let mut writers: Vec<_> = (0..4).map(|_| spawn()).collect();
        let mut emptied = 0;
        for kill in 0..kills {
            std::thread::sleep(Duration::from_micros(8000 + kill * 137 % 4000));
            let writer = &mut writers[kill as usize % 4];
            assert!(writer.try_wait().unwrap().is_none(), "a writer failed");
            writer.kill().unwrap();
            writer.wait().unwrap();
            let id = writer.id();
            emptied += (0..PARTS).filter(|&n| zone.part(n).words[LOCK].load(Ordering::Relaxed) == id).count();
            zone.check();
            *writer = spawn();
        }
        for mut writer in writers {
            writer.kill().unwrap();
            writer.wait().unwrap();
        }
        assert!(zone.check() > 100);
        std::fs::remove_file(&path).unwrap();
        // (More were: another writer often takes the part over before it is
        // looked at here.)
        println!("{kills} killed, {emptied} of them seen in a change");
    }
}
