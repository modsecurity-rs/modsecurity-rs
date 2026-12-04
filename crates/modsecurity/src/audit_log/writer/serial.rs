//! The serial audit log writer: appends every entry to the single file
//! `SecAuditLog` (`path1`).

use crate::audit_log::format;
use std::sync::Arc;

use crate::audit_log::writer::Writer;
use crate::audit_log::{AuditLog, Parts, SetupError};
use crate::transaction::Transaction;
use crate::utils::shared_files::SharedFile;

pub(super) fn open(audit: &AuditLog) -> Result<Writer, SetupError> {
    Ok(Writer::Serial { log: SharedFile::open(&audit.path1)? })
}

pub(super) fn write(
    log: &Arc<SharedFile>,
    audit: &AuditLog,
    transaction: &Transaction<'_>,
    parts: Parts,
) -> Result<(), String> {
    log.write(&format::entry(audit, transaction, parts))
}
