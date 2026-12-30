//! What every storage does, checked for each of them with the same code.

use crate::{Key, Storage};
use std::time::Duration;

/// The key `name` of `group`, for a test.
fn key(group: String, name: &str) -> Key<'static> {
    Key { group: group.leak().as_bytes(), name: name.to_string().leak().as_bytes() }
}

/// What a walk of `group` visits, in order.
fn walked(c: &dyn Storage, group: &str) -> Vec<(String, String)> {
    let mut seen = Vec::new();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    c.walk(group.as_bytes(), &mut |name, value| seen.push((text(name), text(value)))).unwrap();
    seen
}

/// Checks one storage. `p` makes the keys of this run unique (the file may
/// be shared with other tests and runs).
fn check(c: &dyn Storage, p: &str) {
    let k = |record: &str, name: &str| key(format!("{p}{record}::app::"), name);
    let shown = |name: &str, value: &str| (name.to_string(), value.to_string());
    for (record, name, value) in
        [("one", "a", "1"), ("one", "ab", "2"), ("one", "b", "3"), ("two", "a", "4"), ("one", "gone", "5")]
    {
        c.set(k(record, name), value.as_bytes(), None).unwrap();
    }
    c.set_expiry(k("one", "gone"), Duration::ZERO, None).unwrap();
    c.set_expiry(k("one", "b"), Duration::from_secs(1000), None).unwrap();
    c.set_expiry(k("one", "expiry-only"), Duration::from_secs(1000), None).unwrap();

    // One key.
    assert_eq!(c.get(k("one", "a")).unwrap(), Some(b"1".to_vec()));
    assert_eq!(c.get(k("one", "missing")).unwrap(), None);
    assert_eq!(c.get(k("one", "gone")).unwrap(), None, "expired");
    assert_eq!(c.get(k("one", "expiry-only")).unwrap(), None);
    assert_eq!(c.get(k("one", "b")).unwrap(), Some(b"3".to_vec()), "not expired yet");

    // Every live entry of one record, in the order of the keys, and
    // none of another.
    let group = format!("{p}one::app::");
    assert_eq!(walked(c, &group), [shown("a", "1"), shown("ab", "2"), shown("b", "3")]);

    // Updates from the current value.
    let add = |n: u64| {
        move |v: Option<&[u8]>| -> Vec<u8> {
            let current = v.map_or(0, |v| std::str::from_utf8(v).unwrap().parse::<u64>().unwrap());
            (current + n).to_string().into_bytes()
        }
    };
    assert_eq!(c.update(k("one", "n"), &mut add(2), None).unwrap(), b"2", "a new key");
    assert_eq!(c.update(k("one", "n"), &mut add(3), None).unwrap(), b"5");
    assert_eq!(c.get(k("one", "n")).unwrap(), Some(b"5".to_vec()));
    c.set_expiry(k("one", "n"), Duration::from_secs(1000), None).unwrap();
    c.update(k("one", "n"), &mut add(1), None).unwrap();
    c.set_expiry(k("one", "n"), Duration::ZERO, None).unwrap();
    assert_eq!(c.update(k("one", "n"), &mut add(1), None).unwrap(), b"1", "an expired value starts over");
    assert_eq!(c.get(k("one", "n")).unwrap(), Some(b"1".to_vec()), "without its expiry");
    c.set_expiry(k("one", "m"), Duration::from_secs(1000), None).unwrap();
    assert_eq!(c.update(k("one", "m"), &mut add(4), None).unwrap(), b"4", "an expiry alone");
    c.remove(k("one", "n")).unwrap();
    c.remove(k("one", "m")).unwrap();

    // An entry is gone when it has not been written for as long as
    // the timeout of its last write (here, at once).
    let hour = Some(Duration::from_secs(3600));
    c.set(k("one", "idle"), b"7", hour).unwrap();
    assert_eq!(c.get(k("one", "idle")).unwrap(), Some(b"7".to_vec()));
    assert_eq!(c.update(k("one", "idle"), &mut add(1), Some(Duration::ZERO)).unwrap(), b"8");
    assert_eq!(c.get(k("one", "idle")).unwrap(), None, "timed out");
    assert!(!walked(c, &group).contains(&shown("idle", "8")));
    assert_eq!(c.update(k("one", "idle"), &mut add(1), hour).unwrap(), b"1", "and starts over");
    // Setting the expiry is a write: the entry has the timeout it is made with.
    c.set_expiry(k("one", "idle"), Duration::from_secs(1000), Some(Duration::ZERO)).unwrap();
    assert_eq!(c.get(k("one", "idle")).unwrap(), None);

    // A write to an entry that has expired and that nobody read since
    // starts it over: it does not get the time that has passed, ...
    let gone = |name| {
        c.set(k("one", name), b"1", None).unwrap();
        c.set_expiry(k("one", name), Duration::ZERO, None).unwrap();
    };
    gone("idle");
    c.set(k("one", "idle"), b"2", None).unwrap();
    assert_eq!(c.get(k("one", "idle")).unwrap(), Some(b"2".to_vec()));
    // ... and a new expiry does not bring the old value back.
    gone("idle");
    c.set_expiry(k("one", "idle"), Duration::from_secs(1000), None).unwrap();
    assert_eq!(c.get(k("one", "idle")).unwrap(), None);
    c.remove(k("one", "idle")).unwrap();

    // Removal.
    c.remove(k("one", "a")).unwrap();
    c.remove(k("one", "missing")).unwrap();
    assert_eq!(c.get(k("one", "a")).unwrap(), None);
    assert_eq!(c.get(k("one", "ab")).unwrap(), Some(b"2".to_vec()));
    for (record, name) in [("one", "ab"), ("one", "b"), ("two", "a"), ("one", "expiry-only")] {
        c.remove(k(record, name)).unwrap();
    }
}

/// Two storages do not share their keys, also when they share a file.
fn check_keyspaces(one: &dyn Storage, other: &dyn Storage, p: &str) {
    let group = format!("{p}1.2.3.4::app::");
    let key = key(group.clone(), "score");
    one.set(key, b"one", None).unwrap();
    assert_eq!(other.get(key).unwrap(), None);
    other.set(key, b"other", None).unwrap();
    assert_eq!(one.get(key).unwrap(), Some(b"one".to_vec()));
    assert_eq!(walked(other, &group), [("score".to_string(), "other".to_string())]);
    other.remove(key).unwrap();
    assert_eq!(one.get(key).unwrap(), Some(b"one".to_vec()));
    one.remove(key).unwrap();
}

fn run_id() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    format!("contract-{}-{now}-", std::process::id())
}

#[test]
fn in_memory() {
    use crate::backend::in_memory::InMemory;
    check(&InMemory::default(), &run_id());
    check_keyspaces(&InMemory::default(), &InMemory::default(), &run_id());
}

#[cfg(feature = "shared-memory")]
#[test]
fn shared_memory() {
    let zone = crate::backend::shared_memory::tests::zone();
    check(&zone.storage("visitors"), &run_id());
    check_keyspaces(&zone.storage("visitors"), &zone.storage("sessions"), &run_id());
    assert_eq!(zone.check(), 0, "all was removed");
}

// The multi-process tests, for the backends that processes share.
#[cfg(any(feature = "lmdb", feature = "redb", feature = "shared-memory"))]
const WORKER: &str = "MSRS_COLLECTION_WORKER";
#[cfg(any(feature = "lmdb", feature = "redb", feature = "shared-memory"))]
const WRITES_PER_WORKER: usize = 100;

/// The backend `name` with its file at `path`.
#[cfg(any(feature = "lmdb", feature = "redb", feature = "shared-memory"))]
fn backend_at(name: &str, path: &str) -> Box<dyn Storage> {
    match name {
        #[cfg(feature = "lmdb")]
        "lmdb" => {
            crate::backend::lmdb::tests::open_at(path);
            Box::new(crate::backend::lmdb::Lmdb::new("visitors"))
        }
        #[cfg(feature = "redb")]
        "redb" => {
            crate::backend::redb::tests::open_at(path);
            Box::new(crate::backend::redb::Redb::new("visitors"))
        }
        #[cfg(feature = "shared-memory")]
        "shared-memory" => {
            let memory = modsecurity_native::testing::shared_words(path.as_ref(), 1 << 20);
            Box::new(crate::backend::shared_memory::Zone::new(memory).unwrap().storage("visitors"))
        }
        _ => panic!("no backend {name} in this build"),
    }
}

/// Run by [`processes_share`] in a process of its own: a writer writes
/// its keys and adds 1 to the shared counter as many times; the
/// checker (`me == "check"`) then finds every key and the whole count.
#[cfg(any(feature = "lmdb", feature = "redb", feature = "shared-memory"))]
#[test]
#[ignore = "a worker process of the multi-process tests"]
fn worker() {
    let Ok(spec) = std::env::var(WORKER) else { return };
    let [name, path, run, me] = spec.split('|').collect::<Vec<_>>()[..] else { panic!("{spec}") };
    let c = backend_at(name, path);
    let counter = key(run.to_string(), "counter");
    if me == "check" {
        assert_eq!(walked(&*c, run).len(), 4 * WRITES_PER_WORKER + 1);
        let total = (4 * WRITES_PER_WORKER).to_string().into_bytes();
        assert_eq!(c.get(counter).unwrap(), Some(total));
        return;
    }
    let mut add_one = |v: Option<&[u8]>| -> Vec<u8> {
        let current = v.map_or(0, |v| std::str::from_utf8(v).unwrap().parse::<u64>().unwrap());
        (current + 1).to_string().into_bytes()
    };
    for i in 0..WRITES_PER_WORKER {
        c.set(key(run.to_string(), &format!("{me}-{i}")), b"v", None).unwrap();
        c.update(counter, &mut add_one, None).unwrap();
    }
}

/// Four processes write to one storage at the same time; a fifth then
/// finds what each wrote, and no increment of the shared counter is
/// lost. (Processes of their own: the one of the tests may have opened
/// another file already.)
#[cfg(any(feature = "lmdb", feature = "redb", feature = "shared-memory"))]
fn processes_share(name: &str) {
    let dir = std::env::temp_dir().join(format!("msrs-{name}-processes-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("collections").to_str().unwrap().to_string();
    let run = run_id();
    let spawn = |me: &str| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::contract::worker", "--ignored", "--quiet"])
            .env(WORKER, format!("{name}|{path}|{run}|{me}"))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    let writers: Vec<_> = (0..4).map(|w| spawn(&format!("w{w}"))).collect();
    for mut w in writers {
        assert!(w.wait().unwrap().success(), "a writer failed");
    }
    assert!(spawn("check").wait().unwrap().success(), "the checker failed");
}

#[cfg(feature = "lmdb")]
#[test]
fn lmdb_processes_share() {
    processes_share("lmdb");
}

#[cfg(feature = "shared-memory")]
#[test]
fn shared_memory_processes_share() {
    processes_share("shared-memory");
}

#[cfg(feature = "redb")]
#[test]
fn redb_processes_share() {
    processes_share("redb");
}

#[cfg(feature = "redb")]
#[test]
fn redb() {
    crate::backend::redb::tests::database_in_temp_dir();
    check(&crate::backend::redb::Redb::new("visitors"), &run_id());
    check_keyspaces(
        &crate::backend::redb::Redb::new("visitors"),
        &crate::backend::redb::Redb::new("sessions"),
        &run_id(),
    );
}

#[cfg(feature = "lmdb")]
#[test]
fn lmdb() {
    crate::backend::lmdb::tests::provider_in_temp_dir();
    check(&crate::backend::lmdb::Lmdb::new("visitors"), &run_id());
    check_keyspaces(
        &crate::backend::lmdb::Lmdb::new("visitors"),
        &crate::backend::lmdb::Lmdb::new("sessions"),
        &run_id(),
    );
}
