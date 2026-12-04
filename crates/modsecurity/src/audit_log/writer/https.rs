//! The HTTPS audit log writer: posts every entry, as JSON, to the URL
//! given by `SecAuditLog`.

use crate::audit_log::format;
use crate::audit_log::{AuditLog, Parts};
use crate::transaction::Transaction;
use crate::utils::https_client::{HttpsAgent, HttpsClient};

/// Posts the entry, as JSON, with the connections of the writer's `agent`
/// (kept open from one entry to the next).
pub(super) fn write(
    agent: &HttpsAgent,
    audit: &AuditLog,
    transaction: &Transaction<'_>,
    parts: Parts,
) -> Result<(), String> {
    let mut http_client = HttpsClient::new();
    crate::ms_dbg!(transaction, 7, "Sending logs to: {}", audit.path1);

    http_client.set_request_type("application/json");
    http_client.set_request_body(format::json(transaction, parts));
    // A failed upload is not reported.
    http_client.download_with(agent, &audit.path1);
    Ok(())
}
