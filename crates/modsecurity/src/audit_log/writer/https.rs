//! The HTTPS audit log writer: posts every entry, as JSON, to the URL
//! given by `SecAuditLog`.

use crate::audit_log::format;
use crate::audit_log::{AuditLog, Parts};
use crate::transaction::Transaction;
use crate::utils::https_client::{HttpsAgent, Request};

/// How long the post of an entry may take. The entry is sent by the
/// thread that served the request (the logging phase), which waits for
/// it: an entry that is not sent in this time is reported as not saved.
pub(super) const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Posts the entry, as JSON, with the connections of the writer's `agent`
/// (kept open from one entry to the next).
pub(super) fn write(
    agent: &HttpsAgent,
    audit: &AuditLog,
    transaction: &Transaction<'_>,
    parts: Parts,
) -> Result<(), String> {
    crate::ms_dbg!(transaction, 7, "Sending logs to: {}", audit.log());
    let entry = format::json(transaction, parts);
    agent.fetch(audit.log(), Request { key: None, body: Some((&entry, "application/json")) }).map(drop)
}
