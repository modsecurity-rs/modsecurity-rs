//! The request as the connector reports it: the connection, the URI, the
//! headers and the body, each step followed by the rules of its phase.

use std::ops::Range;

use super::arguments::ArgumentOrigin;
use super::{BodyDirection, BodyProcessor, Given, Transaction};
use crate::phases::Phase;
use crate::utils::string::{getline_split, is_space, split};
use modsecurity_codec::url::percent_decoded;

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
        if !self.phase_runs() {
            return;
        }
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

        // The request line is what the request starts with: at offset 0.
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
        self.vars.request_line.set(&rl, 0);
        self.vars.request_protocol.set(&rl[request_line_len + 1..], request_line_len + 1);

        let query = pos_raw_query.map(|p| (&uri_s[p + 1..], p + 1 + method.len() + 1));
        if let Some((qry, qry_offset)) = query {
            self.vars.query_string.set(qry, qry_offset);
        }

        let var_size = pos_raw_query.unwrap_or(uri_s.len());
        self.vars.path_info.set_with_len(&path_info, method.len() + 1, var_size);
        self.vars.request_filename.set_with_len(&path_info, method.len() + 1, var_size);

        if let Some(o) = path_info.iter().rposition(|&c| c == b'/' || c == b'\\')
            && path_info.len() > o + 1
        {
            self.vars.request_basename.set(&path_info[o + 1..], method.len() + 1 + o + 1);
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
        if !self.phase_runs() {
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
            for (name, val) in cookies(value) {
                let ckey = &value[name.clone()];
                self.vars.request_cookies_names.set(ckey, ckey, off + name.start);
                self.vars.request_cookies.set(ckey, &value[val.clone()], off + val.start);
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

        if !self.phase_runs() {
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
        if !self.rules_run() || !self.has_request_body_access() {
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
        if !self.rules_run() {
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
        // declare (`Rules::declare_tx_vars`) as absent: they are not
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

/// The cookies of a `Cookie` header: where the name and the value of each
/// are in it. The header is split at `;`; whitespace before a name and
/// after the last cookie is dropped, a piece with no name is skipped, and
/// a piece without `=` is a name with an empty value (at the end of the
/// name). Both `REQUEST_COOKIES` and the audit log's hiding of cookie
/// values read the header with it.
pub(super) fn cookies(header: &[u8]) -> impl Iterator<Item = (Range<usize>, Range<usize>)> + '_ {
    let mut pieces = getline_split(header, b';').peekable();
    let mut start = 0;
    std::iter::from_fn(move || {
        loop {
            let piece = pieces.next()?;
            let at = start;
            start += piece.len() + 1;
            let len = if pieces.peek().is_none() {
                piece.iter().rposition(|&ch| !is_space(ch)).map_or(0, |p| p + 1)
            } else {
                piece.len()
            };
            let piece = &piece[..len];
            let (name, value) = match piece.iter().position(|&c| c == b'=') {
                None => (0..len, len..len),
                Some(p) => (0..p, p + 1..len),
            };
            let blanks = piece[name.clone()].iter().take_while(|&&ch| is_space(ch)).count();
            if name.len() > blanks {
                return Some((at + blanks..at + name.end, at + value.start..at + value.end));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use crate::{ModSecurity, RulesBuilder, Transaction};

    /// The rules that matched a request from 1.2.3.4, and the status it was
    /// denied with, under `SecRuleEngine <engine>`: rule 1 is a rule of
    /// phase 0 with `actions`, and rule 2 denies in phase 1.
    fn run_phase_0(engine: &str, actions: &str) -> (Vec<crate::rule::Id>, Option<u16>) {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine {engine}\n\
                 SecRule REMOTE_ADDR \"@ipMatch 1.2.3.4\" \"id:1,phase:0,log,{actions}\"\n\
                 SecRule REQUEST_METHOD \"@streq GET\" \"id:2,phase:1,log,deny,status:403\"\n"
            ))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
        assert_eq!(t.vars.remote_addr.value(), b"1.2.3.4", "{engine}");
        // As a connector does: a denied connection goes no further.
        let mut denied = t.intervention();
        if denied.is_none() {
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            denied = t.intervention();
        }
        (t.rule_messages().iter().filter_map(|m| m.rule_id()).collect(), denied.map(|it| it.status))
    }

    /// With the engine off no rule runs, the ones of phase 0 included: in
    /// C++ rule 1 was logged, and could turn the engine on.
    #[test]
    fn the_engine_off_skips_phase_0() {
        for actions in ["deny,status:401", "pass,ctl:ruleEngine=On"] {
            assert_eq!(run_phase_0("Off", actions), (vec![], None), "{actions}");
        }
        assert_eq!(run_phase_0("On", "deny,status:401"), (vec![1], Some(401)));
        assert_eq!(run_phase_0("DetectionOnly", "deny,status:401"), (vec![1, 2], None));
        // A rule of phase 0 can still turn the engine off, or fully on.
        assert_eq!(run_phase_0("On", "pass,ctl:ruleEngine=Off"), (vec![1], None));
        assert_eq!(run_phase_0("DetectionOnly", "pass,ctl:ruleEngine=On"), (vec![1, 2], Some(403)));
    }

    /// The cookies of a `Cookie` header as `REQUEST_COOKIES` and
    /// `REQUEST_COOKIES_NAMES` have them: (name, value, where the name is,
    /// where the value is), counted from the start of the header's value.
    fn cookies(header: &str) -> Vec<(String, String, usize, usize)> {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new().build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.add_request_header(b"Cookie", header.as_bytes());
        let (mut headers, mut names, mut values) = (Vec::new(), Vec::new(), Vec::new());
        t.vars.request_headers.resolve(&mut headers);
        t.vars.request_cookies_names.resolve(&mut names);
        t.vars.request_cookies.resolve(&mut values);
        let base = headers[0].origin()[0].offset;
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        names
            .iter()
            .zip(&values)
            .map(|(n, v)| {
                let (at_name, at_value) = (n.origin()[0].offset - base, v.origin()[0].offset - base);
                assert!(header.as_bytes()[at_name..].starts_with(n.value()), "{header:?}");
                assert!(header.as_bytes()[at_value..].starts_with(v.value()), "{header:?}");
                (text(v.key()), text(v.value()), at_name, at_value)
            })
            .collect()
    }

    /// The request line is at offset 0 also when it is given after a
    /// header, or again. Before, some of its variables were placed after
    /// what the transaction had, and others (`QUERY_STRING`, `REQUEST_URI`)
    /// at the start.
    #[test]
    fn the_request_line_is_at_the_start() {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new().build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.add_request_header(b"Host", b"example.com");
        for _ in 0..2 {
            t.process_uri(b"/a/b?c=d", b"GET", b"1.1");
            let v = &t.vars;
            assert_eq!((v.request_method.offset(), v.request_line.offset()), (0, 0));
            assert_eq!((v.request_uri.offset(), v.request_uri_raw.offset()), (4, 4));
            assert_eq!((v.path_info.offset(), v.request_filename.offset()), (4, 4));
            assert_eq!((v.request_basename.offset(), v.query_string.offset()), (7, 9));
            assert_eq!(v.request_protocol.offset(), 13);
        }
    }

    /// Each cookie is found where it is in the header. Before, the cookies
    /// after one without `=` were placed one byte too far, and so were
    /// those after a piece of whitespace only (by the length of its
    /// whitespace), and the empty value of a cookie without `=` was
    /// placed one byte after its name.
    #[test]
    fn cookies_are_found_where_they_are() {
        let s = |n: &str, v: &str, a: usize, b: usize| (n.to_string(), v.to_string(), a, b);
        assert_eq!(cookies("a=1;b=2"), [s("a", "1", 0, 2), s("b", "2", 4, 6)]);
        assert_eq!(cookies("foo; bar=1"), [s("foo", "", 0, 3), s("bar", "1", 5, 9)]);
        assert_eq!(cookies(" ; a=b"), [s("a", "b", 3, 5)]);
        assert_eq!(cookies(" c ;d=4 "), [s("c ", "", 1, 3), s("d", "4", 4, 6)]);
        assert_eq!(cookies(";;e=5;"), [s("e", "5", 2, 4)]);
    }
}
