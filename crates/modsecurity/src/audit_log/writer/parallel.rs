//! The parallel audit log writer: saves every entry into its own file
//! under `SecAuditLogStorageDir`, and an index line into `SecAuditLog` /
//! `SecAuditLog2`.

use crate::audit_log::format;
use md5::Digest;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;

use crate::audit_log::writer::Writer;
use crate::audit_log::{AuditLog, Parts};
use crate::transaction::Transaction;
use crate::utils::shared_files::SharedFile;
use crate::utils::system::{create_dir, io_reason, strftime_local};

pub(super) fn open(audit: &AuditLog) -> Result<Writer, String> {
    let index = audit.log2.as_ref().or(audit.log.as_ref());
    let index = index.map(|path| SharedFile::open(path)).transpose()?;

    if let Some(dir) = &audit.storage_dir {
        create_dir(dir, audit.directory_permission())?;
    }

    Ok(Writer::Parallel { index })
}

/// Saves the entry, and its index line into `index`.
pub(super) fn write(index: Option<&SharedFile>, transaction: &Transaction<'_>, parts: Parts) -> Result<(), String> {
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
