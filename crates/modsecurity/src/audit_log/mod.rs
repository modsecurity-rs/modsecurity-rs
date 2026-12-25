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

pub use modsecurity_seclang::values::{AuditEngine, Parts, PartsChange};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogFormat {
    Json,
    Native,
}

/// The audit log configuration (`SecAuditEngine`, `SecAuditLog*`) and the
/// writer that saves the relevant transactions. A field that is `None` is a
/// directive that was not given, or was given an empty value.
#[derive(Debug, Default)]
pub struct AuditLog {
    /// `SecAuditEngine` (off when not set).
    pub(crate) engine: Option<AuditEngine>,
    /// `SecAuditLogType` (serial when not set).
    pub(crate) log_type: Option<AuditLogType>,
    /// `SecAuditLogFormat` (native when not set).
    pub(crate) format: Option<AuditLogFormat>,
    /// `SecAuditLog`: the file (or the URL) of the log.
    pub(crate) log: Option<String>,
    /// `SecAuditLog2`: the file of the index of a parallel log, in place
    /// of `SecAuditLog`.
    pub(crate) log2: Option<String>,
    /// `SecAuditLogStorageDir`: where a parallel log has its entries.
    pub(crate) storage_dir: Option<String>,
    /// `SecAuditLogPrefix`: what the lines of a native entry start with.
    pub(crate) prefix: Option<String>,
    /// `SecAuditLogParts`: see [`Self::parts`].
    pub(crate) parts: Option<Parts>,
    /// `SecAuditLogFileMode`: see [`Self::file_mode`].
    pub(crate) file_mode: Option<u32>,
    /// `SecAuditLogDirMode`: see [`Self::dir_mode`].
    pub(crate) dir_mode: Option<u32>,
    /// `SecAuditLogRelevantStatus`.
    relevant_status: Option<Arc<Regex>>,
    /// `SecAuditLogEncryptionKey`.
    pub(crate) encryption_key: Option<Arc<encryption::PublicKey>>,
    /// `SecAuditLogEncryptedParts`. A part listed here is never written in
    /// clear: without a key to encrypt it with (which may come from another
    /// configuration merged later), or in the native format, which has no
    /// place for an encrypted entry, the entry leaves it out.
    pub(crate) encrypted_parts: Option<Parts>,
    /// `SecAuditLogEncryptionCipher`.
    pub(crate) encryption_cipher: Option<encryption::Cipher>,
    /// Whether a rule can turn the audit log on (`ctl:auditEngine=On` or
    /// `RelevantOnly`), which then needs a writer with `SecAuditEngine Off`
    /// too.
    pub(crate) turned_on_by_ctl: bool,

    /// The writer, with the files it opened. It has no reference to this
    /// `AuditLog`: a write reads it through the transaction's rules.
    writer: Option<Writer>,
}

impl AuditLog {
    /// Sets `SecAuditLogRelevantStatus`: fails when the pattern does not
    /// compile. An empty pattern matches no status.
    pub fn set_relevant_status(&mut self, pattern: &str) -> Result<(), String> {
        self.relevant_status = match pattern {
            "" => None,
            _ => Some(Arc::new(
                Regex::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi).map_err(|e| e.to_string())?,
            )),
        };
        Ok(())
    }

    /// The file or the URL of the log (empty when not set).
    pub fn log(&self) -> &str {
        self.log.as_deref().unwrap_or_default()
    }

    /// The parts to log: `SecAuditLogParts` or the default ones.
    pub fn parts(&self) -> Parts {
        self.parts.unwrap_or(Parts::DEFAULT)
    }

    /// The mode of the files a parallel log makes.
    pub fn file_mode(&self) -> u32 {
        self.file_mode.unwrap_or(0o640)
    }

    /// The mode of the directories a parallel log makes.
    pub fn dir_mode(&self) -> u32 {
        self.dir_mode.unwrap_or(0o750)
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
        if matches!(self.engine, None | Some(AuditEngine::Off)) && !self.turned_on_by_ctl {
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
        match t.ctl.audit_engine.or(self.engine) {
            None | Some(AuditEngine::Off) => {
                crate::debug_log!(t, 5, "Audit log engine was not set.");
                // `true`: the caller then logs "Request was relevant to be
                // saved", which the regression test "SecDefaultAction:
                // status + redirect" (config-secdefaultaction.json) expects
                // of a configuration without an audit engine.
                return true;
            }
            Some(AuditEngine::RelevantOnly) if !self.is_relevant(t) => {
                crate::debug_log!(
                    t,
                    9,
                    "Return code `{}' is not interesting to audit logs, relevant code(s): `{}'.",
                    t.http.response_status,
                    self.relevant_status.as_ref().map_or("", |r| r.pattern())
                );
                return false;
            }
            Some(AuditEngine::RelevantOnly | AuditEngine::On) => {}
        }

        crate::debug_log!(t, 5, "Saving this request as part of the audit logs.");
        match &self.writer {
            None => {
                crate::debug_log!(t, 1, "Internal error, audit log writer is null");
            }
            Some(w) => {
                if let Err(error) = w.write(t, parts) {
                    crate::debug_log!(t, 1, "Cannot save the audit log: {}", error);
                    t.ms.report_audit_log_failure(t.log_callback_data.as_deref(), &error);
                    return false;
                }
            }
        }

        true
    }

    /// Whether the transaction is relevant: its response status is, or a
    /// rule has a message for the audit log.
    fn is_relevant(&self, t: &Transaction<'_>) -> bool {
        self.is_relevant_status(t.http.response_status) || t.outcome.rule_messages.iter().any(|m| m.audit_log)
    }

    /// Whether `SecAuditLogRelevantStatus` matches `status`.
    pub(crate) fn is_relevant_status(&self, status: u16) -> bool {
        self.relevant_status.as_ref().is_some_and(|r| r.is_match(status.to_string().as_bytes()))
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
        replace(&mut self.relevant_status, &from.relevant_status);
        replace(&mut self.file_mode, &from.file_mode);
        replace(&mut self.dir_mode, &from.dir_mode);
        replace(&mut self.log_type, &from.log_type);
        replace(&mut self.engine, &from.engine);
        replace(&mut self.parts, &from.parts);
        replace(&mut self.format, &from.format);
        replace(&mut self.encryption_key, &from.encryption_key);
        replace(&mut self.encryption_cipher, &from.encryption_cipher);
        replace(&mut self.encrypted_parts, &from.encrypted_parts);

        self.turned_on_by_ctl |= from.turned_on_by_ctl;

        self.init()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;

    use crate::rule_set::properties::RuleEngine;
    use crate::rule_set::{Rules, RulesBuilder};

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
        let mut from =
            AuditLog { engine: Some(AuditEngine::On), parts: Some(Parts::from_letters("ABFHZ")), ..Default::default() };
        configure(&mut from);
        rules.properties.audit_log.merge(&from).unwrap();
        rules.build()
    }

    #[test]
    fn permissions_and_merge() {
        let mut a = AuditLog::default();
        assert_eq!(a.file_mode(), 0o640);
        assert_eq!(a.dir_mode(), 0o750);

        let mut from = AuditLog {
            log: Some("p1".into()),
            prefix: Some("pre".into()),
            file_mode: Some(0o600),
            format: Some(AuditLogFormat::Json),
            ..Default::default()
        };
        from.set_relevant_status("^5").unwrap();
        // Status not set: the merge succeeds without creating a writer.
        a.log2 = Some("keep".into());
        a.parts = Some(Parts::from_letters("AZ"));
        a.merge(&from).unwrap();
        assert_eq!(a.log(), "p1");
        assert_eq!(a.log2.as_deref(), Some("keep"));
        assert_eq!(a.prefix.as_deref(), Some("pre"));
        assert_eq!(a.file_mode(), 0o600);
        assert_eq!(a.dir_mode(), 0o750);
        assert_eq!(a.parts(), Parts::A | Parts::Z);
        assert_eq!(a.format, Some(AuditLogFormat::Json));
        assert!(a.writer.is_none());
        assert!(a.is_relevant_status(500));
        assert!(!a.is_relevant_status(404));

        // What is not set does not override.
        a.merge(&AuditLog::default()).unwrap();
        assert_eq!(a.log(), "p1");
        assert_eq!(a.parts(), Parts::A | Parts::Z);

        // A serial writer needs a file it can open.
        let from = AuditLog {
            engine: Some(AuditEngine::On),
            log: Some("/nonexistent-dir/x/audit.log".into()),
            ..Default::default()
        };
        assert_eq!(
            a.merge(&from).unwrap_err(),
            "Failed to open file: /nonexistent-dir/x/audit.log: No such file or directory"
        );
        assert!(a.writer.is_none());

        // ctl:auditEngine alone enables the writer.
        let d = temp_dir("ctl");
        let mut a = AuditLog::default();
        let from = AuditLog { turned_on_by_ctl: true, log: Some(p(&d, "a.log")), ..Default::default() };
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
            a.log_type = Some(AuditLogType::Parallel);
            a.log = Some(index.clone());
            a.storage_dir = Some(storage.to_str().unwrap().into());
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
        let error = audit.writer.as_ref().unwrap().write(&t, ABFHZ).unwrap_err();
        assert!(error.starts_with("Not able to write: "), "{error}");
        assert_eq!(std::fs::read_to_string(&index).unwrap(), "");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn parallel_writer_errors() {
        // No storage directory.
        let ms = ModSecurity::new();
        let rules = rules_with(|a| {
            a.log_type = Some(AuditLogType::Parallel);
        });
        let t = Transaction::with_id(&ms, &rules, "x", None);
        let w = Writer::Parallel { index: None };
        assert_eq!(w.write(&t, ABFHZ).unwrap_err(), "Log path is not valid.");
        // Not able to create the storage directory.
        let mut a = AuditLog {
            engine: Some(AuditEngine::On),
            log_type: Some(AuditLogType::Parallel),
            storage_dir: Some("/nonexistent-dir/x".into()),
            ..Default::default()
        };
        let e = a.init().unwrap_err();
        assert!(e.starts_with("Not able to create directory: /nonexistent-dir/x: "), "{}", e);
        // A name that cannot be passed to mkdir is an error like another.
        a.storage_dir = Some("/tmp/a\0b".into());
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
        let mut a = AuditLog { engine: Some(AuditEngine::On), log: Some(first.clone()), ..Default::default() };
        a.init().unwrap();
        a.log = Some(second.clone());
        a.init().unwrap();
        use modsecurity_log::SharedFile;
        assert!(SharedFile::is_open(&second));
        assert!(!SharedFile::is_open(&first));
        drop(a);
        assert!(!SharedFile::is_open(&second));
    }

    #[test]
    fn writer_keeps_its_files_open() {
        let d = temp_dir("refcount");
        let log = p(&d, "a.log");
        let mut a = AuditLog { engine: Some(AuditEngine::On), log: Some(log.clone()), ..Default::default() };
        a.init().unwrap();
        // Re-initialising keeps the file open (new writer opened first).
        a.init().unwrap();
        use modsecurity_log::SharedFile;
        assert!(SharedFile::is_open(&log));
        drop(a);
        assert!(!SharedFile::is_open(&log));
    }
}
