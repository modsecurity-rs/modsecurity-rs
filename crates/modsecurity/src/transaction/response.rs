//! The response as the connector reports it: the status, the headers and
//! the body, each step followed by the rules of its phase.

use super::{BodyDirection, Transaction};
use modsecurity_codec::chars::split;
use modsecurity_seclang::values::Phase;

impl Transaction<'_> {
    /// Phase 3: records the response status and protocol and runs the
    /// response headers rules.
    pub fn process_response_headers(&mut self, code: u16, proto: &str) {
        crate::ms_dbg!(self, 4, "Starting phase RESPONSE_HEADERS. (SecRules 3)");
        self.http.http_code_returned = code;
        let off = self.vars.offset;
        self.vars.response_status.set(code.to_string().as_bytes(), off);
        self.vars.response_protocol.set(proto.as_bytes(), off);

        if !self.phase_runs() {
            return;
        }
        self.evaluate_phase(Phase::ResponseHeaders);
    }

    /// Adds a response header (`RESPONSE_HEADERS`,
    /// `RESPONSE_CONTENT_TYPE`).
    pub fn add_response_header(&mut self, key: &[u8], value: &[u8]) {
        let off = self.vars.offset;
        self.vars.response_headers_names.set(key, key, off);
        self.vars.response_headers.set(key, value, off);
        if key.eq_ignore_ascii_case(b"content-type") {
            // The media type, without its parameters (`; charset=...`) and
            // the white space around it (`text/html ; charset=...`).
            if let Some(v) = split(value, b';').next() {
                self.vars.response_content_type.set(v.trim_ascii(), 0);
            }
        }
    }

    /// Whether the response's content type is one `SecResponseBodyMimeType`
    /// lists (in lower case), which every type is without such a directive.
    fn response_type_is_listed(&self) -> bool {
        let content_type = self.vars.response_content_type.value();
        match &self.rules.properties.response_body_mime_types {
            None => true,
            Some(listed) => listed.types.iter().any(|t| t.as_bytes().eq_ignore_ascii_case(content_type)),
        }
    }

    /// Whether the engine is given access to response bodies
    /// (`SecResponseBodyAccess On`).
    fn response_body_access(&self) -> bool {
        self.rules.properties.settings.response_body_access == Some(true)
    }

    /// Whether the rules of phase 4 will have the body of this response:
    /// with a rule engine that is not off, `SecResponseBodyAccess On` and
    /// a content type of `SecResponseBodyMimeType`. Only such a body is
    /// kept when it is appended. For a connector, once the response
    /// headers are given: a body that is inspected has to come whole (not
    /// as the ranges a client asks for), and one that is not can be sent
    /// as it comes.
    pub fn response_body_is_inspected(&self) -> bool {
        self.rules_run() && self.response_body_access() && self.response_type_is_listed()
    }

    /// Phase 4: runs the response body rules, with the response body when
    /// it is inspected (`SecResponseBodyAccess On` and a content type of
    /// `SecResponseBodyMimeType`). The rules run without it otherwise.
    pub fn process_response_body(&mut self) {
        crate::ms_dbg!(self, 4, "Starting phase RESPONSE_BODY. (SecRules 4)");

        if !self.phase_runs() {
            return;
        }

        if self.response_body_is_inspected() {
            let off = self.vars.offset;
            if self.vars.outbound_data_error.value().is_empty() {
                self.vars.outbound_data_error.set_flag(false, off);
            }
            self.vars.response_body.set(&self.http.response_body, off);
            self.vars.response_content_length.set(self.http.response_body.len().to_string().as_bytes(), off);
        } else {
            self.log_not_inspected();
        }
        self.evaluate_phase(Phase::ResponseBody);
    }

    /// Says in the debug log why the rules are not given the response body.
    fn log_not_inspected(&self) {
        let props = &self.rules.properties;
        if !self.response_body_access() {
            let setting = match props.settings.response_body_access {
                Some(_) => "SecResponseBodyAccess Off",
                None => "no SecResponseBodyAccess",
            };
            crate::ms_dbg!(self, 4, "Response body is disabled ({}): not inspected", setting);
            return;
        }
        crate::ms_dbg!(
            self,
            5,
            "Response Content-Type is {}. It is not marked to be inspected.",
            String::from_utf8_lossy(self.vars.response_content_type.value())
        );
        let listed = props.response_body_mime_types.iter().flat_map(|listed| &listed.types);
        crate::ms_dbg!(
            self,
            8,
            "Content-Type(s) marked to be inspected: {}",
            listed.flat_map(|t| [t, " "]).collect::<String>()
        );
    }

    /// Adds `buf` to the response body, within `SecResponseBodyLimit`.
    /// Returns `false` when the body limit was hit and only a part was
    /// kept (`SecResponseBodyLimitAction ProcessPartial`); see
    /// `append_body` for the limit actions.
    ///
    /// A body no rule will be given is not kept (the audit log has no
    /// response body either), and has no limit: with the rule engine off,
    /// without `SecResponseBodyAccess On`, or with a content type that is
    /// not inspected.
    pub fn append_response_body(&mut self, buf: &[u8]) -> bool {
        if !self.rules_run() {
            crate::ms_dbg!(self, 4, "Not appending response body. Rule engine disabled.");
            return true;
        }
        if !self.response_body_access() {
            crate::ms_dbg!(self, 4, "Not appending response body. Response body access is disabled.");
            return true;
        }
        if !self.response_type_is_listed() {
            crate::ms_dbg!(
                self,
                4,
                "Not appending response body. Response Content-Type is {}. It is not marked to be inspected.",
                String::from_utf8_lossy(self.vars.response_content_type.value())
            );
            return true;
        }

        crate::ms_dbg!(
            self,
            9,
            "Appending response body: {} bytes. Limit set to: {}",
            buf.len() + self.http.response_body.len(),
            self.body_limit(BodyDirection::Response)
        );
        self.append_body(BodyDirection::Response, buf)
    }

    /// Whether the response body went past `SecResponseBodyLimit`: no
    /// more of it is kept for the rules, whatever
    /// `SecResponseBodyLimitAction` says, so a connector that holds the
    /// response until the rules have seen its body need not hold the
    /// rest.
    pub fn response_body_limit_reached(&self) -> bool {
        self.body.response_over_limit
    }

    /// The response body kept so far.
    pub fn response_body(&self) -> &[u8] {
        &self.http.response_body
    }

    /// The length of the response body kept so far.
    pub fn response_body_length(&self) -> usize {
        self.http.response_body.len()
    }

    /// Sets the response status (`RESPONSE_STATUS`).
    pub fn update_status_code(&mut self, code: u16) {
        self.http.http_code_returned = code;
        let off = self.vars.offset;
        self.vars.response_status.set(code.to_string().as_bytes(), off);
    }
}
