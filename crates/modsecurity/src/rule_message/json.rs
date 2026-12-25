//! A rule message as an entry of `messages` in the JSON audit log.

use modsecurity_codec::json_writer::JsonWriter;

use super::{REFERENCE_KEPT, RuleMessage};
use crate::transaction::Transaction;
use modsecurity_codec::log_text::printable;

impl RuleMessage<'_> {
    /// Writes the message of `t` as a JSON object: `message` and
    /// `details`, the values the `sanitize*` actions hide hidden, and with
    /// `mask` (part H encrypted) the request data masked.
    pub(crate) fn write_json(&self, t: &Transaction<'_>, g: &mut JsonWriter, mask: bool) {
        // What the message kept of the reference: the text logs show less.
        let shown = self.shown(t, mask, REFERENCE_KEPT);
        g.open_object();
        g.string_member("message", &shown.message);
        g.string(b"details");
        g.open_object();
        g.string_member("match", &shown.matched);
        g.string_member("reference", &shown.reference);
        g.string_member("ruleId", self.rule.logged_id().to_string().as_bytes());
        g.string_member("file", self.rule.file_name.as_bytes());
        g.string_member("lineNumber", self.rule.line_number.to_string().as_bytes());
        g.string_member("data", printable(&shown.data).as_bytes());
        // 0 without a severity.
        g.string_member("severity", self.severity.unwrap_or(0).to_string().as_bytes());
        g.string_member("ver", self.rule.metadata.ver.as_bytes());
        g.string_member("rev", self.rule.metadata.rev.as_bytes());
        g.string(b"tags");
        g.open_array();
        for tag in &self.tags {
            g.string(&t.logged_text(tag));
        }
        g.close_array();
        g.string_member("maturity", self.rule.metadata.maturity.to_string().as_bytes());
        g.string_member("accuracy", self.rule.metadata.accuracy.to_string().as_bytes());
        g.close_object();
        g.close_object();
    }
}
