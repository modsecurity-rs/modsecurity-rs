//! The audit log writers: serial file, parallel directory tree and HTTPS.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;

use md5::Digest;

use crate::audit_log::{AuditLog, AuditLogType, Parts, format};
use crate::transaction::Transaction;
use crate::utils::https_client::{HttpsAgent, Request};
use crate::utils::shared_files::SharedFile;
use crate::utils::system::{create_dir, io_reason, strftime_local};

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
    /// Every entry goes to its own file under `SecAuditLogStorageDir`; the
    /// index lines to `index`: `SecAuditLog2`, or else `SecAuditLog` (none
    /// without either).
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
            Some(AuditLogType::Parallel) => {
                let index = audit.log2.as_ref().or(audit.log.as_ref());
                let index = index.map(|path| SharedFile::open(path)).transpose()?;
                if let Some(dir) = &audit.storage_dir {
                    create_dir(dir, audit.directory_permission())?;
                }
                Ok(Writer::Parallel { index })
            }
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
            Writer::Parallel { index } => write_parallel(index.as_deref(), transaction, parts),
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

/// Saves the entry into its own file, and its index line into `index`.
fn write_parallel(index: Option<&SharedFile>, transaction: &Transaction<'_>, parts: Parts) -> Result<(), String> {
    let audit = &transaction.rules.properties.audit_log;
    let Some(storage_dir) = &audit.storage_dir else {
        return Err("Log path is not valid.".to_string());
    };

    // Where the entry is stored: a directory per day, in it a directory
    // per minute, and in that a file named after the second and the
    // request id (all from the local time the transaction was created):
    // `/20150710/20150710-1353/20150710-135353-143654723362.584244`
    let time = transaction.time_stamp;
    let day = format!("{storage_dir}{}", strftime_local(time, "/%Y%m%d"));
    let minute = format!("{day}{}", strftime_local(time, "/%Y%m%d-%H%M"));
    let file_name = format!("{minute}{}-{}", strftime_local(time, "/%Y%m%d-%H%M%S"), transaction.id_in_file_name());
    let log = format::entry(transaction, parts);

    let dir_mode = audit.directory_permission();
    create_dir(&day, dir_mode)?;
    create_dir(&minute, dir_mode)?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(audit.file_permission())
        .open(&file_name)
        .map_err(|e| format!("Not able to open: {}. {}", file_name, io_reason(&e)))?;
    // No index line for an entry that is not in its file.
    file.write_all(&log).map_err(|e| format!("Not able to write: {}. {}", file_name, io_reason(&e)))?;
    drop(file);

    if let Some(index) = index {
        index.write(&format::native_index_line(
            transaction,
            &file_name,
            log.len(),
            &modsecurity_codec::hex::encode(&md5::Md5::digest(&log)),
        ))?;
    }

    Ok(())
}
