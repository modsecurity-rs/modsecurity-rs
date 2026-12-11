//! A rule message as text: the error log line, and the lines of the `H`
//! part of the native audit log. The values the `sanitize*` actions hide
//! are hidden (see `Transaction::logged_text`), and the request data is
//! masked when part H of the audit log is encrypted (its values are then
//! only in the encrypted entry).

use std::borrow::Cow;
use std::ops::Range;

use super::{REFERENCE_SHOWN, RuleMessage};
use crate::transaction::Transaction;
use crate::utils::string::{limit_to, to_hex_if_needed};

impl RuleMessage<'_> {
    /// The log line of the message. `code` is the status code of a
    /// disruptive message (`Access denied with code 403`); without one the
    /// line says `Access denied`.
    pub fn log(&self, t: &Transaction<'_>, code: Option<u16>) -> String {
        let (mut line, after_code) = self.around_code(t);
        if let (true, Some(code)) = (self.is_disruptive, code) {
            line.push_str(" with code ");
            line.push_str(&code.to_string());
        }
        line.push_str(&after_code);
        line
    }

    /// The log line of the message after `[client <address>] `, in two
    /// parts: the status code of a disruptive message goes between them
    /// (`... Access denied` and ` (phase 1). ...`).
    pub(crate) fn log_around_code(&self, t: &Transaction<'_>) -> (String, String) {
        let (before, after) = self.around_code(t);
        (client(t) + &before, after)
    }

    /// The error log line: the client address, the line of [`Self::log`]
    /// without a status code, and the error log tail (the server address,
    /// the URI and the unique id).
    pub fn error_log(&self, t: &Transaction<'_>) -> String {
        let tail = to_hex_if_needed(&Self::error_log_tail(t), false);
        format!("{}{} {tail}", client(t), self.log(t, None))
    }

    /// The log line in two parts, around the place of the status code. For
    /// a message that does not disrupt the line is their concatenation.
    fn around_code(&self, t: &Transaction<'_>) -> (String, String) {
        let mut after: Vec<u8> = Vec::with_capacity(2048);
        let before = if self.is_disruptive {
            after.extend_from_slice(format!(" (phase {}). ", self.phase_number()).as_bytes());
            "ModSecurity: Access denied"
        } else {
            "ModSecurity: Warning. "
        };
        after.extend_from_slice(&self.logged_match_message(t));
        after.extend_from_slice(&self.details(t));
        (before.to_string(), to_hex_if_needed(&after, false))
    }

    /// The match message as the text logs write it: the hidden values
    /// hidden in each of its parts, and the quotes of the variable's name
    /// and value, which come from the request, escaped (see
    /// [`push_escaping_quotes`]). The JSON audit log writes the message as
    /// it is, in a JSON string.
    fn logged_match_message(&self, t: &Transaction<'_>) -> Vec<u8> {
        if masks(t) {
            return self.masked_match().to_vec();
        }
        self.matched.as_ref().map_or_else(Vec::new, |m| {
            let param = t.logged_text(&m.param);
            let key = t.logged_text(m.value.key_with_collection());
            let value = t.logged_text(m.value.value());
            m.operator.resolve_match_message(&param, &escape_quotes(&key), &escape_quotes(&value))
        })
    }

    /// The details of the log line: ` [file "..."] [line "..."] ...`.
    fn details(&self, t: &Transaction<'_>) -> Vec<u8> {
        let r = self.rule;
        let mut msg: Vec<u8> = Vec::new();
        let mut push = |s: &[u8]| msg.extend_from_slice(s);
        push(format!(" [file \"{}\"]", r.file_name()).as_bytes());
        push(format!(" [line \"{}\"]", r.line_number()).as_bytes());
        push(format!(" [id \"{}\"]", r.logged_id()).as_bytes());
        push(format!(" [rev \"{}\"]", to_hex_if_needed(r.metadata().rev.as_bytes(), true)).as_bytes());
        push(b" [msg \"");
        if masks(t) {
            push(&t.logged_text(&self.masked_message()));
        } else {
            push(&escape_quotes_in(&t.logged_text(&self.message), &self.message_expanded));
        }
        push(b"\"]");
        let data = t.logged_text(if masks(t) { self.masked_data() } else { &self.data });
        push(format!(" [data \"{}\"]", to_hex_if_needed(&limit_to(200, &data), true)).as_bytes());
        // 0 without a severity.
        push(format!(" [severity \"{}\"]", self.severity.unwrap_or(0)).as_bytes());
        push(format!(" [ver \"{}\"]", to_hex_if_needed(r.metadata().ver.as_bytes(), true)).as_bytes());
        push(format!(" [maturity \"{}\"]", r.metadata().maturity).as_bytes());
        push(format!(" [accuracy \"{}\"]", r.metadata().accuracy).as_bytes());
        for a in &self.tags {
            push(format!(" [tag \"{}\"]", to_hex_if_needed(&t.logged_text(a), true)).as_bytes());
        }
        // The host name and the uri come from the request: their quotes
        // would close the field.
        push(b" [hostname \"");
        push(&escape_quotes(t.http.request_host_name.as_bytes()));
        push(b"\"]");
        push(b" [uri \"");
        push(&escape_quotes(&limit_to(200, &t.http.uri_no_query_string_decoded)));
        push(b"\"]");
        push(format!(" [unique_id \"{}\"]", t.id).as_bytes());
        push(b" [ref \"");
        if masks(t) {
            push(self.masked_reference());
        } else {
            push(&self.logged_reference(REFERENCE_SHOWN));
        }
        push(b"\"]");
        msg
    }

    /// The tail of an error log line: the server address (as `hostname`),
    /// the uri and the unique id.
    pub(crate) fn error_log_tail(t: &Transaction<'_>) -> Vec<u8> {
        let mut msg: Vec<u8> = Vec::new();
        msg.extend_from_slice(b"[hostname \"");
        msg.extend_from_slice(&escape_quotes(t.http.server_ip_address.as_bytes()));
        msg.extend_from_slice(b"\"] [uri \"");
        msg.extend_from_slice(&escape_quotes(&limit_to(200, &t.http.uri_no_query_string_decoded)));
        msg.extend_from_slice(b"\"]");
        msg.extend_from_slice(format!(" [unique_id \"{}\"]", t.id).as_bytes());
        msg
    }
}

/// Whether the request data of the messages of `t` is masked: part H of
/// the audit log is encrypted.
fn masks(t: &Transaction<'_>) -> bool {
    t.rules.properties.audit_log.masks_message_data()
}

/// Writes `value` to `out` with its quotes and backslashes written `\x22`
/// and `\x5c`, as `data` writes them: a value of the request cannot close
/// the field it is in (log forging).
fn push_escaping_quotes(out: &mut Vec<u8>, value: &[u8]) {
    for &c in value {
        match c {
            b'"' => out.extend_from_slice(b"\\x22"),
            b'\\' => out.extend_from_slice(b"\\x5c"),
            c => out.push(c),
        }
    }
}

fn has_quotes(value: &[u8]) -> bool {
    value.iter().any(|&c| c == b'"' || c == b'\\')
}

/// `value` with its quotes and backslashes escaped (see
/// [`push_escaping_quotes`]).
pub(crate) fn escape_quotes(value: &[u8]) -> Cow<'_, [u8]> {
    if !has_quotes(value) {
        return Cow::Borrowed(value);
    }
    let mut escaped = Vec::with_capacity(value.len() + 8);
    push_escaping_quotes(&mut escaped, value);
    Cow::Owned(escaped)
}

/// `text` with the quotes and backslashes inside `ranges` escaped (see
/// [`push_escaping_quotes`]); the rest, the rule's own text, as written.
fn escape_quotes_in<'t>(text: &'t [u8], ranges: &[Range<usize>]) -> Cow<'t, [u8]> {
    if !ranges.iter().any(|r| text.get(r.clone()).is_some_and(has_quotes)) {
        return Cow::Borrowed(text);
    }
    let mut escaped = Vec::with_capacity(text.len() + 8);
    let mut at = 0;
    for r in ranges {
        let Some(value) = text.get(r.clone()) else { continue };
        escaped.extend_from_slice(&text[at..r.start]);
        push_escaping_quotes(&mut escaped, value);
        at = r.end;
    }
    escaped.extend_from_slice(&text[at..]);
    Cow::Owned(escaped)
}

/// How a line that names the client starts.
fn client(t: &Transaction<'_>) -> String {
    to_hex_if_needed(format!("[client {}] ", t.http.client_ip_address).as_bytes(), false)
}
