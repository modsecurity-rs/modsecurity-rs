//! The storage backends of the persistent collections.

mod collection_data;
// The backend of the persistent collections in builds without LMDB or redb.
pub mod in_memory_per_process;
pub mod lmdb;
pub mod redb;
pub mod stored;

/// What every backend does, checked for each of them with the same code.
#[cfg(test)]
mod contract {
    use crate::Collection;
    use std::time::Duration;

    /// What a walk of `prefix` visits, in order.
    fn walked(c: &dyn Collection, prefix: &str) -> Vec<(String, String)> {
        let mut seen = Vec::new();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        c.walk(prefix.as_bytes(), &mut |key, value| seen.push((text(key), text(value)))).unwrap();
        seen
    }

    /// `p` makes the keys of this run
    /// unique (a backend may be shared with other tests and runs).
    fn check(c: &dyn Collection, p: &str) {
        let k = |compartment: &str, name: &str| format!("{p}{compartment}::app::{name}").into_bytes();
        let shown = |name: &str, value: &str| (format!("{p}one::app::{name}"), value.to_string());
        for (compartment, name, value) in
            [("one", "a", "1"), ("one", "ab", "2"), ("one", "b", "3"), ("two", "a", "4"), ("one", "gone", "5")]
        {
            c.set(&k(compartment, name), value.as_bytes(), None).unwrap();
        }
        c.set_expiry(&k("one", "gone"), 0, None).unwrap();
        c.set_expiry(&k("one", "b"), 1000, None).unwrap();
        c.set_expiry(&k("one", "expiry-only"), 1000, None).unwrap();

        // One key.
        assert_eq!(c.get(&k("one", "a")).unwrap(), Some(b"1".to_vec()));
        assert_eq!(c.get(&k("one", "missing")).unwrap(), None);
        assert_eq!(c.get(&k("one", "gone")).unwrap(), None, "expired");
        assert_eq!(c.get(&k("one", "expiry-only")).unwrap(), None);
        assert_eq!(c.get(&k("one", "b")).unwrap(), Some(b"3".to_vec()), "not expired yet");

        // Every live entry of one compartment, in the order of the keys, and
        // none of another.
        let prefix = format!("{p}one::app::");
        assert_eq!(walked(c, &prefix), [shown("a", "1"), shown("ab", "2"), shown("b", "3")]);

        // Updates from the current value.
        let add = |n: u64| {
            move |v: Option<&[u8]>| -> Vec<u8> {
                let current = v.map_or(0, |v| std::str::from_utf8(v).unwrap().parse::<u64>().unwrap());
                (current + n).to_string().into_bytes()
            }
        };
        assert_eq!(c.update(&k("one", "n"), &mut add(2), None).unwrap(), b"2", "a new key");
        assert_eq!(c.update(&k("one", "n"), &mut add(3), None).unwrap(), b"5");
        assert_eq!(c.get(&k("one", "n")).unwrap(), Some(b"5".to_vec()));
        c.set_expiry(&k("one", "n"), 1000, None).unwrap();
        c.update(&k("one", "n"), &mut add(1), None).unwrap();
        c.set_expiry(&k("one", "n"), 0, None).unwrap();
        assert_eq!(c.update(&k("one", "n"), &mut add(1), None).unwrap(), b"1", "an expired value starts over");
        assert_eq!(c.get(&k("one", "n")).unwrap(), Some(b"1".to_vec()), "without its expiry");
        c.set_expiry(&k("one", "m"), 1000, None).unwrap();
        assert_eq!(c.update(&k("one", "m"), &mut add(4), None).unwrap(), b"4", "an expiry alone");
        c.remove(&k("one", "n")).unwrap();
        c.remove(&k("one", "m")).unwrap();

        // An entry is gone when it has not been written for as long as
        // the timeout of its last write (here, at once).
        let hour = Some(Duration::from_secs(3600));
        c.set(&k("one", "idle"), b"7", hour).unwrap();
        assert_eq!(c.get(&k("one", "idle")).unwrap(), Some(b"7".to_vec()));
        assert_eq!(c.update(&k("one", "idle"), &mut add(1), Some(Duration::ZERO)).unwrap(), b"8");
        assert_eq!(c.get(&k("one", "idle")).unwrap(), None, "timed out");
        assert!(!walked(c, &prefix).contains(&shown("idle", "8")));
        assert_eq!(c.update(&k("one", "idle"), &mut add(1), hour).unwrap(), b"1", "and starts over");
        // `expirevar` is a write: the entry has the timeout it is made with.
        // A write without a timeout leaves the entry without one.
        c.set(&k("one", "idle"), b"1", Some(Duration::ZERO)).unwrap();
        c.set_expiry(&k("one", "idle"), 1000, None).unwrap();
        assert_eq!(c.get(&k("one", "idle")).unwrap(), Some(b"1".to_vec()));
        c.set_expiry(&k("one", "idle"), 1000, Some(Duration::ZERO)).unwrap();
        assert_eq!(c.get(&k("one", "idle")).unwrap(), None);
        c.remove(&k("one", "idle")).unwrap();

        // Removal.
        c.remove(&k("one", "a")).unwrap();
        c.remove(&k("one", "missing")).unwrap();
        assert_eq!(c.get(&k("one", "a")).unwrap(), None);
        assert_eq!(c.get(&k("one", "ab")).unwrap(), Some(b"2".to_vec()));
        for (compartment, name) in [("one", "ab"), ("one", "b"), ("two", "a"), ("one", "expiry-only")] {
            c.remove(&k(compartment, name)).unwrap();
        }
    }

    /// Two collections of a backend do not share their keys: what `ip`
    /// holds under a key, `session` does not (they may share a file).
    fn check_keyspaces(ip: &dyn Collection, session: &dyn Collection, p: &str) {
        let key = format!("{p}1.2.3.4::app::score").into_bytes();
        ip.set(&key, b"ip", None).unwrap();
        assert_eq!(session.get(&key).unwrap(), None);
        session.set(&key, b"session", None).unwrap();
        assert_eq!(ip.get(&key).unwrap(), Some(b"ip".to_vec()));
        assert_eq!(
            walked(session, &format!("{p}1.2.3.4::app::")),
            [(format!("{p}1.2.3.4::app::score"), "session".to_string())]
        );
        session.remove(&key).unwrap();
        assert_eq!(ip.get(&key).unwrap(), Some(b"ip".to_vec()));
        ip.remove(&key).unwrap();
    }

    fn run_id() -> String {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        format!("contract-{}-{now}-", std::process::id())
    }

    #[test]
    fn in_memory() {
        use super::in_memory_per_process::InMemoryPerProcess;
        check(&InMemoryPerProcess::default(), &run_id());
        check_keyspaces(&InMemoryPerProcess::default(), &InMemoryPerProcess::default(), &run_id());
    }

    // The multi-process tests, for the backends whose file processes share.
    #[cfg(any(feature = "lmdb", feature = "redb"))]
    const WORKER: &str = "MSRS_COLLECTION_WORKER";
    #[cfg(any(feature = "lmdb", feature = "redb"))]
    const WRITES_PER_WORKER: usize = 100;

    /// The backend `name` with its file at `path`.
    #[cfg(any(feature = "lmdb", feature = "redb"))]
    fn backend_at(name: &str, path: &str) -> Box<dyn Collection> {
        match name {
            #[cfg(feature = "lmdb")]
            "lmdb" => {
                super::lmdb::tests::open_at(path);
                Box::new(super::lmdb::Lmdb::new("IP"))
            }
            #[cfg(feature = "redb")]
            "redb" => {
                super::redb::tests::open_at(path);
                Box::new(super::redb::Redb::new("IP"))
            }
            _ => panic!("no backend {name} in this build"),
        }
    }

    /// Run by [`processes_share`] in a process of its own: a writer writes
    /// its keys and adds 1 to the shared counter as many times; the
    /// checker (`me == "check"`) then finds every key and the whole count.
    #[cfg(any(feature = "lmdb", feature = "redb"))]
    #[test]
    #[ignore = "a worker process of the multi-process tests"]
    fn worker() {
        let Ok(spec) = std::env::var(WORKER) else { return };
        let [name, path, run, me] = spec.split('|').collect::<Vec<_>>()[..] else { panic!("{spec}") };
        let c = backend_at(name, path);
        let counter = format!("{run}counter").into_bytes();
        if me == "check" {
            assert_eq!(walked(&*c, &format!("{run}w")).len(), 4 * WRITES_PER_WORKER);
            let total = (4 * WRITES_PER_WORKER).to_string().into_bytes();
            assert_eq!(c.get(&counter).unwrap(), Some(total));
            return;
        }
        let mut add_one = |v: Option<&[u8]>| -> Vec<u8> {
            let current = v.map_or(0, |v| std::str::from_utf8(v).unwrap().parse::<u64>().unwrap());
            (current + 1).to_string().into_bytes()
        };
        for i in 0..WRITES_PER_WORKER {
            c.set(format!("{run}{me}-{i}").as_bytes(), b"v", None).unwrap();
            c.update(&counter, &mut add_one, None).unwrap();
        }
    }

    /// Four processes write to one file at the same time; a fifth then
    /// finds what each wrote, and no increment of the shared counter is
    /// lost. (Processes of their own: the one of the tests may have opened
    /// another file already.)
    #[cfg(any(feature = "lmdb", feature = "redb"))]
    fn processes_share(name: &str) {
        let dir = std::env::temp_dir().join(format!("msrs-{name}-processes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("collections").to_str().unwrap().to_string();
        let run = run_id();
        let spawn = |me: &str| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "backend::contract::worker", "--ignored", "--quiet"])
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

    #[cfg(feature = "redb")]
    #[test]
    fn redb_processes_share() {
        processes_share("redb");
    }

    #[cfg(feature = "redb")]
    #[test]
    fn redb() {
        super::redb::tests::database_in_temp_dir();
        check(&super::redb::Redb::new("IP"), &run_id());
        check_keyspaces(&super::redb::Redb::new("IP"), &super::redb::Redb::new("SESSION"), &run_id());
    }

    #[cfg(feature = "lmdb")]
    #[test]
    fn lmdb() {
        super::lmdb::tests::provider_in_temp_dir();
        check(&super::lmdb::Lmdb::new("IP"), &run_id());
        check_keyspaces(&super::lmdb::Lmdb::new("IP"), &super::lmdb::Lmdb::new("SESSION"), &run_id());
    }
}
