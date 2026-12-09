//! A rule message as an entry of `messages` in the JSON audit log.

use modsecurity_compat::json::JsonGen;

use super::{MASK, REFERENCE_SHOWN, RuleMessage};
use crate::transaction::Transaction;
use crate::utils::string::{limit_to, to_hex_if_needed};

impl RuleMessage<'_> {
    /// Writes the message of `t` as a JSON object: `message` and
    /// `details`, the values the `sanitize*` actions hide hidden, and with
    /// `mask` (part H encrypted) the request data masked.
    pub(crate) fn write_json(&self, t: &Transaction<'_>, g: &mut JsonGen, mask: bool) {
        g.map_open();
        if mask {
            g.add("message", &t.logged_text(&self.masked_message()));
        } else {
            g.add("message", &t.logged_text(&self.message));
        }
        g.string(b"details");
        g.map_open();
        match (&self.matched, mask) {
            (Some(m), true) => {
                let masked = m.operator.resolve_match_message(&m.param, m.value.key_with_collection(), MASK);
                g.add("match", &t.logged_text(&masked));
            }
            _ => g.add("match", &t.logged_text(&self.match_message())),
        }
        // As the text logs write them: at most 200 bytes of the reference
        // and of `logdata`, which a request can make as long as itself.
        g.add("reference", &self.logged_reference());
        g.add("ruleId", self.rule.logged_id().to_string().as_bytes());
        g.add("file", self.rule.file_name.as_bytes());
        g.add("lineNumber", self.rule.line_number.to_string().as_bytes());
        let data = if mask { self.masked_data() } else { &self.data };
        g.add("data", to_hex_if_needed(&limit_to(REFERENCE_SHOWN, &t.logged_text(data)), false).as_bytes());
        // 0 without a severity.
        g.add("severity", self.severity.unwrap_or(0).to_string().as_bytes());
        g.add("ver", self.rule.metadata().ver.as_bytes());
        g.add("rev", self.rule.metadata().rev.as_bytes());
        g.string(b"tags");
        g.array_open();
        for tag in &self.tags {
            g.string(&t.logged_text(tag));
        }
        g.array_close();
        g.add("maturity", self.rule.metadata().maturity.to_string().as_bytes());
        g.add("accuracy", self.rule.metadata().accuracy.to_string().as_bytes());
        g.map_close();
        g.map_close();
    }
}
