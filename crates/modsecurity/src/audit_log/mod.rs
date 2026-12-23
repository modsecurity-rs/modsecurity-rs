//! The audit log: its configuration (`SecAuditEngine`, `SecAuditLog*`),
//! which transactions are relevant, and the writers that save them.

pub mod encryption;
pub mod format;
pub mod writer;

use crate::audit_log::writer::Writer;
use crate::transaction::Transaction;
use modsecurity_native::regex::{Case, Lines, Regex};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogType {
    Serial,
    Parallel,
    Https,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogStatus {
    // The debug log prints these numbers.
    On = 1,
    Off = 2,
    RelevantOnly = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogFormat {
    Json,
    Native,
}

/// `ctl:auditLogParts=+X` / `-X`: whether parts are added or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartsChange {
    Add,
    Remove,
}

/// `SecAuditLogRelevantStatus`: the pattern and its regex, compiled once.
#[derive(Debug, Clone)]
struct RelevantStatus {
    pattern: String,
    re: Arc<Regex>,
}

impl RelevantStatus {
    /// `None` for an empty pattern, which matches no status; an error
    /// for a pattern that does not compile.
    fn new(pattern: &str) -> Result<Option<Self>, String> {
        if pattern.is_empty() {
            return Ok(None);
        }
        let re = Regex::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi)
            .map_err(|_| format!("Invalid regular expression: {pattern}"))?;
        Ok(Some(RelevantStatus { pattern: pattern.to_string(), re: Arc::new(re) }))
    }
}

/// The value of a directive; an empty one is a directive that was not
/// given.
fn given(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_string())
}

/// The audit log configuration (`SecAuditEngine`, `SecAuditLog*`) and the
/// writer that saves the relevant transactions.
#[derive(Debug, Default)]
pub struct AuditLog {
    /// `SecAuditLog`: the file (or the URL) of the log.
    log: Option<String>,
    /// `SecAuditLog2`: the file of the index of a parallel log, in place
    /// of `SecAuditLog`.
    log2: Option<String>,
    /// `SecAuditLogStorageDir`: where a parallel log has its entries.
    storage_dir: Option<String>,
    /// `SecAuditLogPrefix`: what the lines of a native entry start with.
    prefix: Option<String>,
    /// `SecAuditLogFormat` (native when not set).
    format: Option<AuditLogFormat>,

    /// `SecAuditLogParts`, when set.
    parts: Option<Parts>,
    /// `SecAuditLogFileMode` / `SecAuditLogDirMode`, when set.
    file_permission: Option<u32>,
    directory_permission: Option<u32>,

    /// `SecAuditEngine` (off when not set).
    status: Option<AuditLogStatus>,
    /// `SecAuditLogType` (serial when not set).
    audit_type: Option<AuditLogType>,
    /// `SecAuditLogRelevantStatus` (`None` when not set or empty).
    relevant: Option<RelevantStatus>,

    /// The writer, with the files it opened. It has no reference to this
    /// `AuditLog`: the owner passes itself to every write.
    writer: Option<Writer>,
    /// Rules have at least one `ctl:auditEngine` action On or RelevantOnly.
    ctl_audit_engine_active: bool,

    /// `SecAuditLogEncryptionKey`, when set.
    encryption_key: Option<Arc<encryption::PublicKey>>,
    /// `SecAuditLogEncryptedParts`, when set.
    encrypted_parts: Option<Parts>,
    /// `SecAuditLogEncryptionCipher`, when set.
    encryption_cipher: Option<encryption::Cipher>,
}

bitflags::bitflags! {
    /// The parts of an audit log entry (`SecAuditLogParts`). The bit
    /// values are fixed: the debug log shows a set of parts as that
    /// number.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Parts: i32 {
        /// The entry header (always written).
        const A = 2;
        /// Request headers.
        const B = 4;
        /// Request body.
        const C = 8;
        /// Intermediary response headers. Not implemented: the native
        /// format writes an empty section.
        const D = 16;
        /// Response body.
        const E = 32;
        /// Response headers.
        const F = 64;
        /// Actual response body. Not implemented: the native format writes
        /// an empty section.
        const G = 128;
        /// The trailer: the rule messages (and, in JSON, the producer).
        const H = 256;
        /// The request body without the files of a multipart body, in place
        /// of C. Not implemented: the native format writes an empty section.
        const I = 512;
        /// The files of a multipart body. Not implemented: the native format
        /// writes an empty section.
        const J = 1024;
        /// Every rule that matched. Not implemented: the native format
        /// writes an empty section.
        const K = 2048;
        /// The end of the entry (always written).
        const Z = 4096;
    }
}

impl Parts {
    /// The parts logged when `SecAuditLogParts` is not set.
    pub const DEFAULT: Parts = Parts::A.union(Parts::B).union(Parts::C).union(Parts::F).union(Parts::H).union(Parts::Z);

    /// Whether `c` is the letter of a part (in upper case, as
    /// `ctl:auditLogParts` takes them).
    pub fn is_letter(c: u8) -> bool {
        Self::from_name(char::from(c).encode_utf8(&mut [0; 4])).is_some()
    }

    /// The parts whose letter (either case) appears anywhere in `letters`;
    /// other bytes are ignored.
    pub fn from_letters(letters: &str) -> Parts {
        letters.chars().filter_map(|c| Self::from_name(c.to_ascii_uppercase().encode_utf8(&mut [0; 4]))).collect()
    }

    /// The letters of the parts, in order (`ABCFHZ`).
    pub fn letters(self) -> String {
        self.iter_names().map(|(letter, _)| letter).collect()
    }
}

impl PartsChange {
    /// `parts` after this change of `changed` (`ctl:auditLogParts=+E`,
    /// `=-FH`).
    pub fn apply(self, parts: Parts, changed: Parts) -> Parts {
        match self {
            PartsChange::Add => parts | changed,
            PartsChange::Remove => parts - changed,
        }
    }
}

impl AuditLog {
    const DEFAULT_FILE_PERMISSION: u32 = 0o640;
    const DEFAULT_DIRECTORY_PERMISSION: u32 = 0o750;

    /// A configuration with nothing set.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_storage_dir_mode(&mut self, permission: u32) {
        self.directory_permission = Some(permission);
    }

    pub fn set_file_mode(&mut self, permission: u32) {
        self.file_permission = Some(permission);
    }

    pub fn set_status(&mut self, status: AuditLogStatus) {
        self.status = Some(status);
    }

    /// `SecAuditLogRelevantStatus`: fails when the pattern does not
    /// compile.
    pub fn set_relevant_status(&mut self, relevant_status: &str) -> Result<(), String> {
        self.relevant = RelevantStatus::new(relevant_status)?;
        Ok(())
    }

    pub fn set_log(&mut self, path: &str) {
        self.log = given(path);
    }

    /// `SecAuditLog` (empty when not set).
    pub fn log(&self) -> &str {
        self.log.as_deref().unwrap_or_default()
    }

    pub fn set_log2(&mut self, path: &str) {
        self.log2 = given(path);
    }

    pub fn set_storage_dir(&mut self, path: &str) {
        self.storage_dir = given(path);
    }

    pub fn set_prefix(&mut self, prefix: &str) {
        self.prefix = given(prefix);
    }

    pub fn set_format(&mut self, format: AuditLogFormat) {
        self.format = Some(format);
    }

    pub fn directory_permission(&self) -> u32 {
        self.directory_permission.unwrap_or(Self::DEFAULT_DIRECTORY_PERMISSION)
    }

    pub fn file_permission(&self) -> u32 {
        self.file_permission.unwrap_or(Self::DEFAULT_FILE_PERMISSION)
    }

    /// The parts to log: `SecAuditLogParts` or the default ones.
    pub fn parts(&self) -> Parts {
        self.parts.unwrap_or(Parts::DEFAULT)
    }

    pub fn set_parts(&mut self, parts: &str) {
        self.parts = Some(Parts::from_letters(parts));
    }

    pub fn set_type(&mut self, audit_type: AuditLogType) {
        self.audit_type = Some(audit_type);
    }

    pub fn set_encryption_key(&mut self, key: encryption::PublicKey) {
        self.encryption_key = Some(Arc::new(key));
    }

    /// `SecAuditLogEncryptedParts`. A part listed here is never written in
    /// clear: without a key to encrypt it with (`SecAuditLogEncryptionKey`,
    /// which may come from another configuration merged later), or in the
    /// native format, which has no place for an encrypted entry, the entry
    /// leaves it out.
    pub fn set_encrypted_parts(&mut self, parts: &str) {
        self.encrypted_parts = Some(Parts::from_letters(parts));
    }

    pub fn set_encryption_cipher(&mut self, cipher: encryption::Cipher) {
        self.encryption_cipher = Some(cipher);
    }

    /// The parts written encrypted (`SecAuditLogEncryptedParts`, none when
    /// not set). C and I are both the request body (I without the uploaded
    /// files): either one encrypted encrypts both, so that the one in
    /// clear does not show what the other hides.
    pub fn encrypted_parts(&self) -> Parts {
        let parts = self.encrypted_parts.unwrap_or(Parts::empty());
        if parts.intersects(Parts::C | Parts::I) { parts | Parts::C | Parts::I } else { parts }
    }

    /// The key and the cipher to encrypt with, when parts are encrypted.
    pub(crate) fn encryption(&self) -> Option<(&encryption::PublicKey, encryption::Cipher)> {
        let key = self.encryption_key.as_deref().filter(|_| !self.encrypted_parts().is_empty())?;
        Some((key, self.encryption_cipher.unwrap_or_default()))
    }

    /// Whether the request data of the rule messages is masked wherever
    /// they are written (the error log, the intervention, the audit log):
    /// when part H is encrypted, that data is only in the encrypted entry.
    pub fn masks_message_data(&self) -> bool {
        self.encrypted_parts().contains(Parts::H)
    }

    /// (Re)creates the writer for the configured type. The `Err` carries
    /// the error message.
    pub fn init(&mut self) -> Result<(), String> {
        if matches!(self.status, None | Some(AuditLogStatus::Off)) && !self.ctl_audit_engine_active {
            self.writer = None;
            return Ok(());
        }

        // The new writer opens its files before the previous one releases
        // its own (with the assignment), so a file both use stays open. If
        // it fails, what it opened is released and the previous writer is
        // kept.
        let writer = Writer::open(self)?;
        self.writer = Some(writer);
        Ok(())
    }

    /// Writes the `parts` of the transaction to the audit log: always
    /// when the engine is on; with `RelevantOnly`, when the response
    /// status is relevant or a rule message is to be audit logged.
    /// Returns `false` when such a transaction was not relevant or
    /// writing failed, and `true` otherwise: also when the engine is off
    /// and when there is no writer, which save nothing.
    pub fn save_if_relevant(&self, t: &Transaction<'_>, parts: Parts) -> bool {
        // A `ctl:auditEngine` of the transaction overrides the configuration.
        let status = t.ctl.audit_engine.or(self.status);
        let transaction_audit_log_status = match status {
            Some(s @ (AuditLogStatus::On | AuditLogStatus::RelevantOnly)) => s,
            None | Some(AuditLogStatus::Off) => {
                crate::ms_dbg!(t, 5, "Audit log engine was not set.");
                // `true`: the caller then logs "Request was relevant to be
                // saved", which the regression test "SecDefaultAction:
                // status + redirect" (config-secdefaultaction.json) expects
                // of a configuration without an audit engine.
                return true;
            }
        };

        let save_anyway = t.outcome.rule_messages.iter().any(|m| m.audit_log);

        if transaction_audit_log_status == AuditLogStatus::RelevantOnly
            && !self.is_relevant(t.http.http_code_returned)
            && !save_anyway
        {
            crate::ms_dbg!(
                t,
                9,
                "Return code `{}' is not interesting to audit logs, relevant code(s): `{}'.",
                t.http.http_code_returned,
                self.relevant.as_ref().map_or("", |r| r.pattern.as_str())
            );
            return false;
        }

        crate::ms_dbg!(t, 5, "Saving this request as part of the audit logs.");
        match &self.writer {
            None => {
                crate::ms_dbg!(t, 1, "Internal error, audit log writer is null");
            }
            Some(w) => {
                if let Err(error) = w.write(self, t, parts) {
                    crate::ms_dbg!(t, 1, "Cannot save the audit log: {}", error);
                    t.report_audit_log_failure(&error);
                    return false;
                }
            }
        }

        true
    }

    pub fn is_relevant(&self, status: u16) -> bool {
        self.relevant.as_ref().is_some_and(|r| r.re.is_match(status.to_string().as_bytes()))
    }

    pub fn set_ctl_audit_engine_active(&mut self) {
        self.ctl_audit_engine_active = true;
    }

    /// Overrides this configuration with the values set in `from`, then
    /// re-initialises the writer.
    pub fn merge(&mut self, from: &AuditLog) -> Result<(), String> {
        fn replace<T: Clone>(to: &mut Option<T>, from: &Option<T>) {
            if from.is_some() {
                to.clone_from(from);
            }
        }
        replace(&mut self.log, &from.log);
        replace(&mut self.log2, &from.log2);
        replace(&mut self.storage_dir, &from.storage_dir);
        replace(&mut self.prefix, &from.prefix);
        replace(&mut self.relevant, &from.relevant);
        replace(&mut self.file_permission, &from.file_permission);
        replace(&mut self.directory_permission, &from.directory_permission);
        replace(&mut self.audit_type, &from.audit_type);
        replace(&mut self.status, &from.status);
        replace(&mut self.parts, &from.parts);
        replace(&mut self.format, &from.format);
        replace(&mut self.encryption_key, &from.encryption_key);
        replace(&mut self.encryption_cipher, &from.encryption_cipher);
        replace(&mut self.encrypted_parts, &from.encrypted_parts);

        self.ctl_audit_engine_active |= from.ctl_audit_engine_active;

        self.init()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;

    use crate::rules_set::properties::RuleEngine;
    use crate::rules_set::{Rules, RulesBuilder};

    use std::path::{Path, PathBuf};

    const ABFHZ: Parts = Parts::A.union(Parts::B).union(Parts::F).union(Parts::H).union(Parts::Z);

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("msrs-auditlog-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn p(d: &Path, f: &str) -> String {
        d.join(f).to_str().unwrap().to_string()
    }

    fn rules_with(configure: impl FnOnce(&mut AuditLog)) -> Rules {
        let mut rules = RulesBuilder::new();
        rules.properties.settings.rule_engine = Some(RuleEngine::Enabled);
        let mut from = AuditLog::new();
        from.set_status(AuditLogStatus::On);
        from.set_parts("ABFHZ");
        configure(&mut from);
        rules.properties.audit_log.merge(&from).unwrap();
        rules.build()
    }

    #[test]
    fn parts_parsing() {
        let mut a = AuditLog::new();
        assert_eq!(a.parts(), ABFHZ | Parts::C);
        assert_eq!(a.parts(), Parts::DEFAULT);
        a.set_parts("abfhz");
        assert_eq!(a.parts(), ABFHZ);
        a.set_parts("");
        assert_eq!(a.parts(), Parts::empty());
        // Every letter anywhere in the string counts, other bytes are ignored.
        a.set_parts("x-K+jIgEdCa");
        assert_eq!(a.parts().bits(), 2 | 8 | 16 | 32 | 128 | 512 | 1024 | 2048);
        assert_eq!(PartsChange::Add.apply(ABFHZ, Parts::from_letters("+E")), ABFHZ | Parts::E);
        assert_eq!(PartsChange::Add.apply(Parts::empty(), Parts::from_letters("kz")), Parts::K | Parts::Z);
        assert_eq!(PartsChange::Remove.apply(ABFHZ, Parts::from_letters("-b")), ABFHZ - Parts::B);
        assert_eq!(PartsChange::Remove.apply(ABFHZ, Parts::from_letters("E")), ABFHZ);
    }

    #[test]
    fn permissions_and_merge() {
        let mut a = AuditLog::new();
        assert_eq!(a.file_permission(), 0o640);
        assert_eq!(a.directory_permission(), 0o750);

        let mut from = AuditLog::new();
        from.set_log("p1");
        from.set_prefix("pre");
        from.set_file_mode(0o600);
        from.set_relevant_status("^5").unwrap();
        from.set_format(AuditLogFormat::Json);
        // Status not set: the merge succeeds without creating a writer.
        a.set_log2("keep");
        a.set_parts("AZ");
        a.merge(&from).unwrap();
        assert_eq!(a.log(), "p1");
        assert_eq!(a.log2.as_deref(), Some("keep"));
        assert_eq!(a.prefix.as_deref(), Some("pre"));
        assert_eq!(a.file_permission(), 0o600);
        assert_eq!(a.directory_permission(), 0o750);
        assert_eq!(a.parts(), Parts::A | Parts::Z);
        assert_eq!(a.format, Some(AuditLogFormat::Json));
        assert!(a.writer.is_none());
        assert!(a.is_relevant(500));
        assert!(!a.is_relevant(404));

        // What is not set, or is empty, does not override.
        let mut empty = AuditLog::new();
        empty.set_log("");
        a.merge(&empty).unwrap();
        assert_eq!(a.log(), "p1");
        assert_eq!(a.parts(), Parts::A | Parts::Z);

        // A serial writer needs a file it can open.
        let mut from = AuditLog::new();
        from.set_status(AuditLogStatus::On);
        from.set_log("/nonexistent-dir/x/audit.log");
        assert_eq!(
            a.merge(&from).unwrap_err(),
            "Failed to open file: /nonexistent-dir/x/audit.log: No such file or directory"
        );
        assert!(a.writer.is_none());

        // ctl:auditEngine alone enables the writer.
        let d = temp_dir("ctl");
        let mut a = AuditLog::new();
        let mut from = AuditLog::new();
        from.set_ctl_audit_engine_active();
        from.set_log(&p(&d, "a.log"));
        a.merge(&from).unwrap();
        assert!(a.writer.is_some());
    }

    /// An entry that cannot be written is an error, and has no index
    /// line. (The write error was ignored, and the index named a file
    /// that was empty or cut short.)
    #[test]
    fn an_entry_that_is_not_written_has_no_index_line() {
        let d = temp_dir("parfull");
        let (index, storage) = (p(&d, "index.log"), d.join("entries"));
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Parallel);
            a.set_log(&index);
            a.set_storage_dir(storage.to_str().unwrap());
        });
        let ms = ModSecurity::new();
        let mut t = Transaction::with_id(&ms, &rules, "id-full", None);
        t.time_stamp = 1_700_000_000;
        // The entry's file is a device that takes no data.
        let time = |format: &str| crate::utils::system::strftime_local(t.time_stamp, format);
        let minute = storage.join(time("%Y%m%d")).join(time("%Y%m%d-%H%M"));
        std::fs::create_dir_all(&minute).unwrap();
        std::os::unix::fs::symlink("/dev/full", minute.join(format!("{}-id-full", time("%Y%m%d-%H%M%S")))).unwrap();

        let audit = &rules.properties.audit_log;
        let error = audit.writer.as_ref().unwrap().write(audit, &t, ABFHZ).unwrap_err();
        assert!(error.starts_with("Not able to write: "), "{error}");
        assert_eq!(std::fs::read_to_string(&index).unwrap(), "");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn parallel_writer_errors() {
        // No storage directory.
        let ms = ModSecurity::new();
        let rules = rules_with(|a| {
            a.set_type(AuditLogType::Parallel);
        });
        let t = Transaction::with_id(&ms, &rules, "x", None);
        let w = Writer::Parallel { index: None };
        assert_eq!(w.write(&rules.properties.audit_log, &t, ABFHZ).unwrap_err(), "Log path is not valid.");
        // Not able to create the storage directory.
        let mut a = AuditLog::new();
        a.set_status(AuditLogStatus::On);
        a.set_type(AuditLogType::Parallel);
        a.set_storage_dir("/nonexistent-dir/x");
        let e = a.init().unwrap_err();
        assert!(e.starts_with("Not able to create directory: /nonexistent-dir/x: "), "{}", e);
        // A name that cannot be passed to mkdir is an error like another.
        a.set_storage_dir("/tmp/a\0b");
        assert!(a.init().unwrap_err().starts_with("Not able to create directory: /tmp/a\0b: "));
    }

    /// Re-initialising with another `SecAuditLog` (a later configuration
    /// merged into the rule set) keeps the new file open and releases the
    /// old one. (C++ released the new configuration's files with the old
    /// writer: the new log was closed and the old one stayed open.)
    #[test]
    fn reinit_with_another_file() {
        let d = temp_dir("reinit");
        let (first, second) = (p(&d, "first.log"), p(&d, "second.log"));
        let mut a = AuditLog::new();
        a.set_status(AuditLogStatus::On);
        a.set_log(&first);
        a.init().unwrap();
        a.set_log(&second);
        a.init().unwrap();
        use crate::utils::shared_files::SharedFile;
        assert!(SharedFile::is_open(&second));
        assert!(!SharedFile::is_open(&first));
        drop(a);
        assert!(!SharedFile::is_open(&second));
    }

    #[test]
    fn writer_keeps_its_files_open() {
        let d = temp_dir("refcount");
        let log = p(&d, "a.log");
        let mut a = AuditLog::new();
        a.set_status(AuditLogStatus::On);
        a.set_log(&log);
        a.init().unwrap();
        // Re-initialising keeps the file open (new writer opened first).
        a.init().unwrap();
        use crate::utils::shared_files::SharedFile;
        assert!(SharedFile::is_open(&log));
        drop(a);
        assert!(!SharedFile::is_open(&log));
    }
}
