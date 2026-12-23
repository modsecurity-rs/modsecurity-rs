//! The audit log writers: serial file, parallel directory tree and HTTPS.

pub mod parallel;

use std::sync::Arc;

use crate::audit_log::{AuditLog, AuditLogType, Parts, format};
use crate::transaction::Transaction;
use crate::utils::https_client::{HttpsAgent, Request};
use crate::utils::shared_files::SharedFile;

/// The length of the boundary of an entry.
const BOUNDARY_LENGTH: usize = 8;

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

    /// Saves the `parts` of `transaction`.
    pub fn write(&self, audit: &AuditLog, transaction: &Transaction<'_>, parts: Parts) -> Result<(), String> {
        match self {
            Writer::Serial { log } => log.write(&format::entry(audit, transaction, parts)),
            Writer::Parallel { index } => parallel::write(index.as_deref(), audit, transaction, parts),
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

/// A boundary of `BOUNDARY_LENGTH` random alphanumeric
/// characters, from the `rand` crate's thread local generator. The C
/// library `rand()` is not used, so creating an engine does not reseed the
/// host process's `rand()`.
pub fn generate_boundary() -> String {
    use rand::Rng;
    const ALPHANUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    let mut rng = rand::rng();
    (0..BOUNDARY_LENGTH).map(|_| char::from(ALPHANUM[rng.random_range(0..ALPHANUM.len())])).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundary_is_alphanumeric() {
        let b = generate_boundary();
        assert_eq!(b.len(), BOUNDARY_LENGTH);
        assert!(b.bytes().all(|c| c.is_ascii_alphanumeric()));
    }
}
