//! Failures reported in the server log.

use crate::RulesBuilder;
use crate::collection::{Collection, StorageError};
use crate::instance::*;
use crate::transaction::Transaction;
use modsecurity_collections::KeyExclusions;
use modsecurity_native::regex::Regex;
use modsecurity_types::variable_value::VariableValue;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A storage that fails whatever is asked of it.
struct Broken;

impl Collection for Broken {
    fn set(&self, _: &[u8], _: &[u8], _: Option<Duration>) -> Result<(), StorageError> {
        Err(StorageError::new("put", "the disk is full"))
    }
    fn update(
        &self,
        _: &[u8],
        _: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
        _: Option<Duration>,
    ) -> Result<Vec<u8>, StorageError> {
        Err(StorageError::new("put", "the disk is full"))
    }
    fn remove(&self, _: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::new("del", "the disk is full"))
    }
    fn set_expiry(&self, _: &[u8], _: u64, _: Option<Duration>) -> Result<(), StorageError> {
        Err(StorageError::new("put", "the disk is full"))
    }
    fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        Err(StorageError::new("get", "the disk is full"))
    }
    fn resolve_key(&self, _: &[u8], _: &mut Vec<VariableValue>) -> Result<(), StorageError> {
        Err(StorageError::new("cursor", "the disk is full"))
    }
    fn resolve_names(
        &self,
        _: &[u8],
        _: Option<&Regex>,
        _: &mut Vec<VariableValue>,
        _: &KeyExclusions,
    ) -> Result<(), StorageError> {
        Err(StorageError::new("cursor", "the disk is full"))
    }
}

/// A storage that fails is reported in the server log (as text, once
/// a minute, whatever the callback takes), and the rules go on without
/// what it holds.
#[test]
fn a_storage_that_fails_is_in_the_server_log() {
    for format in [ServerLogFormat::Text, ServerLogFormat::RuleMessage] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut ms = ModSecurity::new();
        ms.ip_collection = Box::new(Broken);
        let sink = seen.clone();
        ms.set_server_log_cb(
            format,
            Box::new(move |_, entry| {
                if let ServerLogEntry::Text(text) = entry {
                    sink.lock().unwrap().push(text.to_string());
                }
            }),
        );
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecAction \"id:1,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1\"\n\
                 SecRule &IP:hits \"@eq 0\" \"id:2,phase:1,deny,status:403\"\n",
            )
            .unwrap();
        let rules = rules.build();
        for _ in 0..3 {
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_connection("192.0.2.1", 1, "127.0.0.1", 80);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            assert_eq!(t.intervention().map(|it| it.status), Some(403));
        }
        let expected =
            ["ModSecurity: Warning. The persistent collections cannot be used: put failed (the disk is full)"];
        assert_eq!(*seen.lock().unwrap(), expected, "{format:?}");
    }
}

/// An audit log that cannot be written (here a full disk) is reported
/// in the server log, once a minute: the entries are lost, and the
/// requests go on.
#[cfg(target_os = "linux")]
#[test]
fn an_audit_log_that_fails_is_in_the_server_log() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut ms = ModSecurity::new();
    let sink = seen.clone();
    ms.set_server_log_cb(
        ServerLogFormat::Text,
        Box::new(move |_, entry| {
            if let ServerLogEntry::Text(text) = entry {
                sink.lock().unwrap().push(text.to_string());
            }
        }),
    );
    let mut rules = RulesBuilder::new();
    rules
        .load(
            "SecRuleEngine On\nSecAuditEngine On\nSecAuditLogType Serial\nSecAuditLog /dev/full\n\
             SecAction \"id:1,phase:1,nolog,deny,status:403\"\n",
        )
        .unwrap();
    let rules = rules.build();
    for _ in 0..3 {
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("192.0.2.1", 1, "127.0.0.1", 80);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        assert_eq!(t.intervention().map(|it| it.status), Some(403));
        t.process_logging();
    }
    let expected =
        ["ModSecurity: Warning. The audit log cannot be written: failed to write: /dev/full: No space left on device"];
    assert_eq!(*seen.lock().unwrap(), expected);
}

/// The file of the persistent collections is in the directory of
/// `SecDataDir`; one that cannot be made there is in the server log.
#[cfg(any(feature = "lmdb", feature = "redb"))]
#[test]
fn the_collections_file_is_in_sec_data_dir() {
    let dir = std::env::temp_dir().join(format!("msrs-data-dir-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let missing = dir.join("missing");
    for (data_dir, expect) in [(&dir, "stored"), (&missing, "error")] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "engine_tests::failures::data_dir_worker", "--ignored", "--nocapture"])
            .env("MSRS_DATA_DIR", data_dir)
            .env("MSRS_DATA_DIR_EXPECT", expect)
            .output()
            .unwrap();
        assert!(output.status.success(), "{expect}: {}", String::from_utf8_lossy(&output.stdout));
    }
    let name = if cfg!(feature = "redb") { "modsec-shared-collections.redb" } else { "modsec-shared-collections" };
    assert!(dir.join(name).exists());
    assert!(!missing.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The worker of [`the_collections_file_is_in_sec_data_dir`], in a
/// process of its own (the directory is chosen once per process): with
/// `SecDataDir` from the environment, a counter is stored and read
/// back, or the server log says why not.
#[cfg(any(feature = "lmdb", feature = "redb"))]
#[test]
#[ignore = "a worker process of the_collections_file_is_in_sec_data_dir"]
fn data_dir_worker() {
    let Ok(dir) = std::env::var("MSRS_DATA_DIR") else { return };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut ms = ModSecurity::new();
    let sink = seen.clone();
    ms.set_server_log_cb(
        ServerLogFormat::Text,
        Box::new(move |_, entry| {
            if let ServerLogEntry::Text(text) = entry {
                sink.lock().unwrap().push(text.to_string());
            }
        }),
    );
    let mut rules = RulesBuilder::new();
    rules
        .load(&format!(
            "SecRuleEngine On\nSecDataDir {dir}\n\
             SecAction \"id:1,phase:1,nolog,pass,initcol:ip=%{{REMOTE_ADDR}}\"\n\
             SecAction \"id:3,phase:1,nolog,pass,setvar:ip.hits=+1\"\n\
             SecRule IP:hits \"@ge 2\" \"id:2,phase:1,deny,status:403\"\n"
        ))
        .unwrap();
    let rules = rules.build();
    let statuses: Vec<_> = (0..2)
        .map(|_| {
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_connection(&format!("192.0.2.{}", std::process::id() % 250), 1, "127.0.0.1", 80);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            t.intervention().map(|it| it.status)
        })
        .collect();
    println!("{statuses:?} {:?}", seen.lock().unwrap());
    if std::env::var("MSRS_DATA_DIR_EXPECT").as_deref() == Ok("stored") {
        assert_eq!(statuses, [None, Some(403)]);
        assert_eq!(*seen.lock().unwrap(), Vec::<String>::new());
    } else {
        assert_eq!(statuses, [None, None]);
        let name = if cfg!(feature = "redb") { "modsec-shared-collections.redb" } else { "modsec-shared-collections" };
        let logged = seen.lock().unwrap().clone();
        assert_eq!(logged.len(), 1, "{logged:?}");
        let expected = format!("The persistent collections cannot be used: open failed ({dir}/{name}: ");
        assert!(logged[0].contains(&expected), "{logged:?}");
    }
}
