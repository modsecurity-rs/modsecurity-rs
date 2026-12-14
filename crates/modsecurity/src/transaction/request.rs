//! The request as the connector reports it: the connection, the URI, the
//! headers and the body, each step followed by the rules of its phase.

use super::arguments::ArgumentOrigin;
use super::{BodyDirection, BodyProcessor, Given, Transaction};
use crate::phases::Phase;
use crate::rules_set::properties::RuleEngine;
use crate::utils::string::{getline_split, is_space, split};
use modsecurity_transformations::url::percent_decoded;

impl Transaction<'_> {
    /// [`Self::process_connection`] with socket addresses. IPv6 addresses
    /// are written without brackets (`::1`), as servers report them.
    pub fn process_connection_addrs(&mut self, client: std::net::SocketAddr, server: std::net::SocketAddr) {
        let (c, s) = (client.ip().to_string(), server.ip().to_string());
        self.process_connection(&c, client.port(), &s, server.port());
    }

    /// Records the client and server addresses and ports and runs the
    /// rules of the connection phase.
    pub fn process_connection(&mut self, client: &str, c_port: u16, server: &str, s_port: u16) {
        self.http.client_ip_address = client.to_string();
        self.http.server_ip_address = server.to_string();
        if self.http.request_host_name.is_empty() {
            self.http.request_host_name = server.to_string();
        }
        self.http.client_port = c_port;
        self.http.server_port = s_port;
        crate::ms_dbg!(self, 4, "Transaction context created.");
        crate::ms_dbg!(self, 4, "Starting phase CONNECTION. (SecRules 0)");

        let off = self.vars.offset;
        self.vars.remote_host.set(self.http.client_ip_address.as_bytes(), off);
        self.vars.unique_id.set(self.id.as_bytes(), off);
        self.vars.remote_addr.set(self.http.client_ip_address.as_bytes(), off);
        self.vars.server_addr.set(self.http.server_ip_address.as_bytes(), off);
        self.vars.server_port.set(self.http.server_port.to_string().as_bytes(), off);
        self.vars.remote_port.set(self.http.client_port.to_string().as_bytes(), off);
        self.evaluate_phase(Phase::Connection);
    }

    /// Records the request line (URI, method, HTTP version) and fills the
    /// URI variables and the query string arguments. No rules run here.
    pub fn process_uri(&mut self, uri: &[u8], method: &[u8], http_version: &[u8]) {
        crate::ms_dbg!(self, 4, "Starting phase URI. (SecRules 0 + 1/2)");
        self.http.http_version = String::from_utf8_lossy(http_version).into_owned();
        self.http.uri = uri.to_vec();
        let mut uri_s: &[u8] = uri;

        // A URI fragment is kept only in `http.uri`, `REQUEST_URI_RAW` and
        // `REQUEST_LINE`.
        if let Some(pos) = uri_s.iter().position(|&c| c == b'#') {
            uri_s = &uri_s[..pos];
        }

        let pos_raw_query = uri_s.iter().position(|&c| c == b'?');
        let path_info_raw = match pos_raw_query {
            None => uri_s,
            Some(p) => &uri_s[..p],
        };
        let path_info = percent_decoded(path_info_raw);
        self.http.uri_decoded = percent_decoded(uri_s);

        let off = self.vars.offset;
        self.vars.request_method.set(method, 0);

        // `METHOD URI HTTP/VERSION`: REQUEST_LINE, and REQUEST_PROTOCOL at
        // its end.
        let request_line_len = method.len() + 1 + uri.len();
        let mut rl = Vec::with_capacity(request_line_len + 6 + http_version.len());
        rl.extend_from_slice(method);
        rl.push(b' ');
        rl.extend_from_slice(uri);
        rl.extend_from_slice(b" HTTP/");
        rl.extend_from_slice(http_version);
        self.vars.request_line.set(&rl, off);
        self.vars.request_protocol.set(&rl[request_line_len + 1..], off + request_line_len + 1);

        let query = pos_raw_query.map(|p| (&uri_s[p + 1..], p + 1 + method.len() + 1));
        if let Some((qry, qry_offset)) = query {
            self.vars.query_string.set(qry, qry_offset);
        }

        let var_size = pos_raw_query.unwrap_or(uri_s.len());
        self.vars.path_info.set_with_len(&path_info, off + method.len() + 1, var_size);
        self.vars.request_filename.set_with_len(&path_info, off + method.len() + 1, var_size);

        if let Some(o) = path_info.iter().rposition(|&c| c == b'/' || c == b'\\')
            && path_info.len() > o + 1
        {
            self.vars.request_basename.set(&path_info[o + 1..], off + method.len() + 1 + o + 1);
        }
        self.http.uri_no_query_string_decoded = path_info;
        self.vars.offset = self.vars.request_line.value().len();

        // REQUEST_URI: the decoded URI without its scheme and host, when it
        // has them (most URIs start with the path).
        let d = &self.http.uri_decoded;
        // `scheme://host/path`: the first `:` is followed by `//`, and
        // the path starts at the next `/`.
        let path_start = if d.first().is_some_and(|&c| c != b'/')
            && let Some(colon) = d.iter().position(|&c| c == b':')
            && let Some(host) = d[colon + 1..].strip_prefix(b"//")
            && let Some(path) = host.iter().position(|&c| c == b'/')
        {
            colon + 3 + path
        } else {
            0
        };
        self.vars.request_uri.set_with_len(&self.http.uri_decoded[path_start..], method.len() + 1, uri_s.len());
        self.vars.request_uri_raw.set(uri, method.len() + 1);

        match query {
            // The query string of this URI, as QUERY_STRING has it.
            Some((qry, qry_offset)) => {
                if !qry.is_empty() {
                    self.extract_arguments(ArgumentOrigin::Get, qry, qry_offset);
                }
            }
            // No query string: QUERY_STRING keeps what an earlier URI of
            // the transaction set, and its arguments are added again.
            None => {
                if !self.vars.query_string.value().is_empty() {
                    let qs = self.vars.query_string.value().to_vec();
                    let qo = self.vars.query_string.offset();
                    self.extract_arguments(ArgumentOrigin::Get, &qs, qo);
                }
            }
        }

        self.vars.offset += 1;
    }

    /// Phase 1: runs the request headers rules.
    pub fn process_request_headers(&mut self) {
        crate::ms_dbg!(self, 4, "Starting phase REQUEST_HEADERS.  (SecRules 1)");
        if self.rule_engine() == RuleEngine::Disabled {
            crate::ms_dbg!(self, 4, "Rule engine disabled, returning...");
            return;
        }
        self.validate_openapi_parameters();
        self.evaluate_phase(Phase::RequestHeaders);
    }

    /// Adds a request header (`REQUEST_HEADERS`, `AUTH_TYPE`).
    pub fn add_request_header(&mut self, key: &[u8], value: &[u8]) {
        let off = self.vars.offset;
        self.vars.request_headers_names.set(key, key, off);
        self.vars.offset = off + key.len() + 2;
        let off = self.vars.offset;
        self.vars.request_headers.set(key, value, off);

        let is = |name: &[u8]| key.eq_ignore_ascii_case(name);
        if is(b"authorization") {
            let ty = split(value, b' ').next().unwrap_or_default();
            self.vars.auth_type.set(ty, off);
        }

        if is(b"cookie") {
            let mut local_offset = off;
            let mut cookies = getline_split(value, b';').peekable();
            while let Some(mut c) = cookies.next() {
                if cookies.peek().is_none() {
                    // Whitespace after the last cookie is dropped.
                    let end = c.iter().rposition(|&ch| !is_space(ch)).map_or(0, |p| p + 1);
                    c = &c[..end];
                }
                // An empty pair, as in `Cookie: ;;foo=bar`, is skipped.
                if c.is_empty() {
                    local_offset += 1;
                    continue;
                }
                let (ckey, cval) = match c.iter().position(|&x| x == b'=') {
                    None => (c, &b""[..]),
                    Some(p) => (&c[..p], &c[p + 1..]),
                };
                // Leading whitespace is trimmed from the key, as ModSecurity v2
                // does.
                let blanks = ckey.iter().take_while(|&&ch| is_space(ch)).count();
                let ckey = &ckey[blanks..];
                local_offset += blanks;
                if ckey.is_empty() {
                    local_offset = local_offset + c.len() + 1;
                    continue;
                }
                self.vars.request_cookies_names.set(ckey, ckey, local_offset);
                local_offset = local_offset + ckey.len() + 1;
                self.vars.request_cookies.set(ckey, cval, local_offset);
                local_offset = local_offset + cval.len() + 1;
            }
        }

        if is(b"content-type") {
            let l = value.to_ascii_lowercase();
            let processor = if l.starts_with(b"multipart/form-data") {
                Some(BodyProcessor::Multipart)
            } else if l.starts_with(b"application/x-www-form-urlencoded") {
                Some(BodyProcessor::UrlEncoded)
            } else {
                None
            };
            if let Some(processor) = processor {
                self.body.from_content_type = Some(processor);
                self.vars.reqbody_processor.set(processor.name().as_bytes(), off);
            }
        }

        if is(b"host") {
            let host = split(value, b':').next().unwrap_or_default();
            self.vars.server_name.set(host, off);
        }
        self.vars.offset = off + value.len() + 1;
    }

    /// Phase 2: parses the request body with its body processor and runs
    /// the request body rules. Without access to the body
    /// (`SecRequestBodyAccess Off`) the rules of the phase still run, on
    /// everything but the body: it is not parsed, and the audit log does
    /// not write it.
    pub fn process_request_body(&mut self) {
        crate::ms_dbg!(self, 4, "Starting phase REQUEST_BODY. (SecRules 2)");

        if self.rule_engine() == RuleEngine::Disabled {
            crate::ms_dbg!(self, 4, "Rule engine disabled, returning...");
            return;
        }

        if self.vars.inbound_data_error.value().is_empty() {
            self.vars.inbound_data_error.set_flag(false, 0);
        }

        if self.request_body_access() {
            self.parse_request_body();
            self.set_request_body_variables();
            self.validate_openapi_body();
            self.body.given_to_rules = Given::Yes;
        } else {
            // No body, so no error in it: the rules that ask
            // (`REQBODY_ERROR "!@eq 0"`) get an answer.
            let off = self.vars.offset;
            self.vars.reqbody_error.set_flag(false, off);
            self.vars.reqbody_processor_error.set_flag(false, off);
            self.body.given_to_rules = Given::No;
        }

        self.evaluate_phase(Phase::RequestBody);
    }

    /// [`Self::append_request_body`] with the content of a file.
    ///
    /// With a `SecRequestBodyLimit`, at most one byte more than the limit is
    /// read: that byte tells [`Self::append_request_body`] that the body is
    /// over the limit, and the rest is cut off or rejected anyway.
    pub fn request_body_from_file(&mut self, path: &str) -> std::io::Result<bool> {
        use std::io::Read;
        if self.rule_engine() == RuleEngine::Disabled || !self.has_request_body_access() {
            crate::ms_dbg!(
                self,
                4,
                "Not loading request body from file. Rule engine or request body access is disabled."
            );
            return Ok(true);
        }
        let limit = self.body_limit(BodyDirection::Request);
        let read = || -> std::io::Result<(u64, Vec<u8>)> {
            let file = std::fs::File::open(path)?;
            let size = file.metadata()?.len();
            let max = if limit > 0 { limit.saturating_add(1) } else { u64::MAX };
            let mut s = Vec::with_capacity(usize::try_from(size.min(max)).unwrap_or(0));
            file.take(max).read_to_end(&mut s)?;
            Ok((size, s))
        };
        let (size, s) = read().inspect_err(|_| {
            crate::ms_dbg!(self, 3, "Failed to open request body at: {}", path);
        })?;
        crate::ms_dbg!(self, 9, "Adding request body: {} bytes. Limit set to: {}", size, limit);
        Ok(self.append_request_body(&s))
    }

    /// Adds `buf` to the request body, within `SecRequestBodyLimit`.
    /// Returns `false` when the body limit was hit and only a part was kept
    /// (`SecRequestBodyLimitAction ProcessPartial`); see
    /// `append_body` for the limit actions.
    ///
    /// A body no rule will be given is not kept, and has no limit: with
    /// the rule engine off, or without access to the request body
    /// (`SecRequestBodyAccess Off`, `ctl:requestBodyAccess=Off`).
    pub fn append_request_body(&mut self, buf: &[u8]) -> bool {
        if self.rule_engine() == RuleEngine::Disabled {
            crate::ms_dbg!(self, 4, "Not appending request body. Rule engine disabled.");
            return true;
        }
        if !self.has_request_body_access() {
            crate::ms_dbg!(self, 4, "Not appending request body. Request body access is disabled.");
            return true;
        }
        crate::ms_dbg!(
            self,
            9,
            "Appending request body: {} bytes. Limit set to: {}",
            buf.len(),
            self.body_limit(BodyDirection::Request)
        );
        self.append_body(BodyDirection::Request, buf)
    }

    /// Whether the request body went past `SecRequestBodyLimit`: no more
    /// of it is kept for the rules.
    pub(crate) fn request_body_limit_reached(&self) -> bool {
        self.body.request_over_limit
    }

    /// The length of the request body kept so far.
    pub fn request_body_length(&self) -> usize {
        self.http.request_body.len()
    }

    /// Sets the host name the logs report (ignored when empty).
    pub fn set_request_host_name(&mut self, hostname: &str) {
        if !hostname.is_empty() {
            self.http.request_host_name = hostname.to_string();
        }
    }

    /// Sets `TX:key` to `value`, as `setvar:tx.key=value` sets it: the
    /// connector gives the rules a value the request alone does not have
    /// (nginx's `modsecurity_tx_var`, a TLS fingerprint for instance). Keys
    /// ignore case, as those of `TX` do. Set before
    /// [`Self::process_request_headers`], the value is there for the rules
    /// of every phase.
    pub fn set_tx_var(&mut self, key: &[u8], value: &[u8]) {
        crate::ms_dbg!(
            self,
            8,
            "Saving variable: TX:{} with value: {}",
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(value)
        );
        self.collections.tx.set(key, value);
        // The folded steps of the plan took a key the connector did not
        // declare (`RulesSet::declare_tx_vars`) as absent: they are not
        // right for this transaction.
        if !self.eval.tx_set_before_rules && self.rules.plan().relies_on(key) {
            crate::ms_dbg!(
                self,
                9,
                "TX:{} is set before the rules and was not declared: all the rules are evaluated",
                String::from_utf8_lossy(key)
            );
            self.eval.tx_set_before_rules = true;
        }
    }

    /// The value of `TX:key` so far (keys ignore case), for the connector
    /// to give to the server: nginx's `$modsecurity_tx_<key>`, a score the
    /// rules computed for the access log, for instance.
    pub fn tx_var(&self, key: &[u8]) -> Option<&[u8]> {
        self.collections.tx.get(key)
    }
}
