//! The audit log writers: serial file, parallel directory tree and HTTPS.

pub mod parallel;

use std::sync::Arc;

use crate::audit_log::{AuditLog, AuditLogType, Parts, format};
use crate::transaction::Transaction;
use crate::utils::https_client::{HttpsAgent, Request};
use crate::utils::shared_files::SharedFile;

/// How long the post of an entry may take. The entry is sent by the
/// thread that served the request (the logging phase), which waits for
/// it: an entry that is not sent in this time is reported as not saved.
const HTTPS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// An audit log writer (serial file, parallel directory tree or HTTPS),
/// with the files it opened (closed when it is dropped).
#[derive(Debug)]
pub enum Writer {
    /// Every entry goes to `SecAuditLog`.
    Serial { log: Arc<SharedFile> },
    /// Every entry goes to its own file; the index lines to `index`:
    /// `SecAuditLog2`, or else `SecAuditLog` (none without either).
    Parallel { index: Option<Arc<SharedFile>> },
    /// Every entry is posted to the URL `SecAuditLog`, with the connections
    /// of `agent`.
    Https { agent: HttpsAgent },
}

impl Writer {
    /// Creates the writer of `SecAuditLogType` (serial when not set) and
    /// opens what it needs.
    pub fn open(audit: &AuditLog) -> Result<Self, String> {
        match audit.audit_type {
            Some(AuditLogType::Parallel) => parallel::open(audit),
            Some(AuditLogType::Https) => Ok(Writer::Https { agent: HttpsAgent::new(HTTPS_TIMEOUT) }),
            Some(AuditLogType::Serial) | None => Ok(Writer::Serial { log: SharedFile::open(audit.log())? }),
        }
    }

    /// Saves the `parts` of `transaction`, as the audit log of its rules
    /// says.
    pub fn write(&self, transaction: &Transaction<'_>, parts: Parts) -> Result<(), String> {
        let audit = &transaction.rules.properties.audit_log;
        match self {
            Writer::Serial { log } => log.write(&format::entry(transaction, parts)),
            Writer::Parallel { index } => parallel::write(index.as_deref(), transaction, parts),
            // As JSON, with the connections of the agent (kept open from
            // one entry to the next).
            Writer::Https { agent } => {
                crate::ms_dbg!(transaction, 7, "Sending logs to: {}", audit.log());
                let entry = format::json(transaction, parts);
                agent.fetch(audit.log(), Request { key: None, body: Some((&entry, "application/json")) }).map(drop)
            }
        }
    }
}
