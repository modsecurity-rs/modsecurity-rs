//! The request as the connector reports it: the connection, the URI, the
//! headers and the body, each step followed by the rules of its phase.

use std::borrow::Cow;
use std::ops::Range;

use super::arguments::ArgumentSource;
use super::{BodyDirection, BodyProcessor, Given, Transaction};
use modsecurity_codec::ascii::is_space;
use modsecurity_codec::split::{split_at_first, split_terminator};
use modsecurity_codec::url::percent_decoded;
use modsecurity_seclang::values::Phase;
use modsecurity_variables::VariableOrigin;

impl Transaction<'_> {
    /// [`Self::process_connection`] with socket addresses. IPv6 addresses
    /// are written without brackets (`::1`), as servers report them.
    pub fn process_connection_addrs(&mut self, client: std::net::SocketAddr, server: std::net::SocketAddr) {
        let (c, s) = (client.ip().to_string(), server.ip().to_string());
        self.process_connection(&c, client.port(), &s, server.port());
    }

    /// Records the client and server addresses and ports and runs the
    /// rules of the connection phase.
    pub fn process_connection(&mut self, client: &str, client_port: u16, server: &str, server_port: u16) {
        self.http.client_ip_address = client.to_string();
        self.http.server_ip_address = server.to_string();
        if self.http.request_host_name.is_empty() {
            self.http.request_host_name = server.to_string();
        }
        self.http.client_port = client_port;
        self.http.server_port = server_port;
        crate::debug_log!(self, 4, "Transaction context created.");
        crate::debug_log!(self, 4, "Starting phase CONNECTION. (SecRules 0)");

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
        crate::debug_log!(self, 4, "Starting phase URI. (SecRules 0 + 1/2)");
        self.http.http_version = String::from_utf8_lossy(http_version).into_owned();
        self.http.uri = uri.to_vec();

        // The request line is what the request starts with: at offset 0.
        let uri_at = method.len() + 1;
        let protocol_at = uri_at + uri.len() + 1;
        let request_line = [method, b" ", uri, b" HTTP/", http_version].concat();
        self.vars.request_method.set(method, 0);
        self.vars.request_line.set(&request_line, 0);
        self.vars.request_protocol.set(&request_line[protocol_at..], protocol_at);
        self.vars.request_uri_raw.set(uri, uri_at);
        self.vars.offset = request_line.len();

        // The rules get the target in origin form, the path and the query
        // that a server serves. What another form has before them stays in
        // `REQUEST_URI_RAW` and `REQUEST_LINE`, and so does a fragment
        // (and in `http.uri`).
        let target = uri.split(|&c| c == b'#').next().unwrap_or_default();
        let origin = OriginForm::of(target, method);
        let (sent, at) = (origin.sent, uri_at + origin.at);
        let path_len = sent.iter().position(|&c| c == b'?').unwrap_or(sent.len());

        // A decoded value has the place and the length of what was decoded,
        // and a path that was not sent has no length.
        let path = match origin.implied_path {
            Some(implied) => implied.to_vec(),
            None => percent_decoded(&sent[..path_len]),
        };
        let path_origin = VariableOrigin { offset: at, length: path_len };
        self.vars.path_info.set_at(&path, path_origin);
        self.vars.request_filename.set_at(&path, path_origin);
        if let Some(separator) = path.iter().rposition(|&c| c == b'/' || c == b'\\')
            && path.len() > separator + 1
        {
            self.vars.request_basename.set(&path[separator + 1..], at + separator + 1);
        }

        let mut decoded = percent_decoded(sent);
        decoded.splice(0..0, origin.implied_path.unwrap_or_default().iter().copied());
        self.vars.request_uri.set_at(&decoded, VariableOrigin { offset: at, length: sent.len() });

        if let Some(query) = sent.get(path_len + 1..) {
            let query_at = at + path_len + 1;
            self.vars.query_string.set(query, query_at);
            if !query.is_empty() {
                self.http.query_refused_at = self.extract_arguments(ArgumentSource::Get, query, query_at);
            }
        }

        self.vars.offset += 1;
    }

    /// Phase 1: runs the request headers rules.
    pub fn process_request_headers(&mut self) {
        crate::debug_log!(self, 4, "Starting phase REQUEST_HEADERS.  (SecRules 1)");
        if !self.phase_runs() {
            return;
        }
        self.validate_openapi_parameters();
        self.check_jwts();
        self.evaluate_phase(Phase::RequestHeaders);
    }

    /// Adds a request header: `REQUEST_HEADERS` and what is read from the
    /// headers (`AUTH_TYPE`, the cookies, the body processor of the
    /// `Content-Type`, `SERVER_NAME`).
    ///
    /// The blanks (SP, HTAB) around `value` are not part of the value of a
    /// field (RFC 9110, section 5.5), whether the server left them out or
    /// not: the rules and everything read from the header get the value
    /// without them, as the application does. The offsets count the header
    /// as it was given.
    pub fn add_request_header(&mut self, key: &[u8], value: &[u8]) {
        let given = value.len();
        let (blanks, value) = field_value(value);
        let off = self.vars.offset;
        self.vars.request_headers_names.add(key, key, off);
        let off = off + key.len() + 2 + blanks;
        self.vars.request_headers.add(key, value, off);

        let is = |name: &[u8]| key.eq_ignore_ascii_case(name);
        if is(b"authorization") {
            let ty = split_at_first(value, b' ').0;
            self.vars.auth_type.set(ty, off);
        }

        if is(b"cookie") {
            for (name, val) in cookies(value) {
                let ckey = &value[name.clone()];
                self.vars.request_cookies_names.add(ckey, ckey, off + name.start);
                self.vars.request_cookies.add(ckey, &value[val.clone()], off + val.start);
            }
        }

        if is(b"content-type")
            && let Some(processor) = processor_of_content_type(value)
        {
            self.body.from_content_type = Some(processor);
            self.vars.reqbody_processor.set(processor.name().as_bytes(), off);
        }

        if is(b"host") {
            self.vars.server_name.set(&server_name(value), off);
        }
        self.vars.offset = off + (given - blanks) + 1;
    }

    /// Sets `SERVER_NAME` to `host`, the host the server chose its virtual
    /// server by, for a server that knows it. It is not always the `Host`
    /// header: a request line with an absolute URI (`GET http://host/
    /// HTTP/1.1`) names the host, and the server ignores the header (RFC
    /// 9112, section 3.2.2). To be called after the request headers were
    /// added; the place of the value in the request stays the one of the
    /// `Host` header.
    pub fn set_server_name(&mut self, host: &[u8]) {
        let offset = self.vars.server_name.offset();
        self.vars.server_name.set(&server_name(host), offset);
    }

    /// Phase 2: parses the request body with its body processor and runs
    /// the request body rules. Without access to the body
    /// (`SecRequestBodyAccess Off`) the rules of the phase still run, on
    /// everything but the body: it is not parsed, and the audit log does
    /// not write it.
    pub fn process_request_body(&mut self) {
        crate::debug_log!(self, 4, "Starting phase REQUEST_BODY. (SecRules 2)");

        if !self.phase_runs() {
            return;
        }

        if self.vars.inbound_data_error.value().is_empty() {
            self.vars.inbound_data_error.set_flag(false, 0);
        }

        self.log_request_body_access();
        if self.has_request_body_access() {
            self.parse_request_body();
            self.set_full_request();
            self.set_request_body_variables();
            self.validate_openapi_body();
            self.body.given_to_rules = Given::Yes;
        } else {
            // No body, so no error in it: the rules that ask
            // (`REQBODY_ERROR "!@eq 0"`) get an answer.
            let off = self.vars.offset;
            self.vars.reqbody_error.set_flag(false, off);
            self.vars.reqbody_processor_error.set_flag(false, off);
            self.set_full_request();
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
        if !self.request_body_is_inspected() {
            crate::debug_log!(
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
            crate::debug_log!(self, 3, "Failed to open request body at: {}", path);
        })?;
        crate::debug_log!(self, 9, "Adding request body: {} bytes. Limit set to: {}", size, limit);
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
            crate::debug_log!(self, 4, "Not appending request body. Rule engine disabled.");
            return true;
        }
        if !self.has_request_body_access() {
            crate::debug_log!(self, 4, "Not appending request body. Request body access is disabled.");
            return true;
        }
        crate::debug_log!(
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
        crate::debug_log!(
            self,
            8,
            "Saving variable: TX:{} with value: {}",
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(value)
        );
        self.tx.set(key, value);
    }

    /// The value of `TX:key` so far (keys ignore case), for the connector
    /// to give to the server: nginx's `$modsecurity_tx_<key>`, a score the
    /// rules computed for the access log, for instance.
    pub fn tx_var(&self, key: &[u8]) -> Option<&[u8]> {
        self.tx.get(key)
    }
}

/// The value of a header field without the blanks (SP, HTAB) around it,
/// and how many of them were before it.
fn field_value(given: &[u8]) -> (usize, &[u8]) {
    let blank = |c: &u8| matches!(c, b' ' | b'\t');
    let start = given.iter().position(|c| !blank(c)).unwrap_or(given.len());
    let end = given.iter().rposition(|c| !blank(c)).map_or(start, |last| last + 1);
    (start, &given[start..end])
}

/// The host of a `Host` header as a server compares it when it chooses the
/// virtual host: without the port, in lower case and without the dot that
/// can end a name (`Example.COM.:8080` is `example.com`). An IPv6 literal
/// keeps its brackets, which is how its colons are told from the one of
/// the port.
fn server_name(host: &[u8]) -> Cow<'_, [u8]> {
    let end = match host.first() {
        Some(b'[') => host.iter().position(|&c| c == b']').map_or(host.len(), |bracket| bracket + 1),
        _ => host.iter().position(|&c| c == b':').unwrap_or(host.len()),
    };
    let mut name = &host[..end];
    while let [rest @ .., b'.'] = name {
        name = rest;
    }
    if name.iter().any(u8::is_ascii_uppercase) { Cow::Owned(name.to_ascii_lowercase()) } else { Cow::Borrowed(name) }
}

/// A request target in origin form: its path and its query (RFC 9112,
/// section 3.2.1), which is what a server serves and what the rules on a
/// path are written for. A target in another form is read as servers read
/// it:
///
/// - `scheme://authority/path?query` (the absolute form) is its path and
///   query. Without a path it asks for `/` (RFC 9110, section 4.2.3), or
///   with `OPTIONS` for `*`, the server itself: `http://host?a=b` is
///   `/?a=b`.
/// - `scheme:/path`, `scheme:?query` and `scheme:` are what follows the
///   `:`, as Apache httpd serves them (`http:/admin` is `/admin`). There is
///   no authority, so nothing stands for a path that is not there.
/// - Anything else is kept as sent: `/path`, `*`, `host:443`, `?query`,
///   `http:admin`, and a scheme that is not one (RFC 3986, section 3.1:
///   a letter, then letters, digits, `+`, `-` and `.`).
struct OriginForm<'t> {
    /// Where the path and the query start in the target.
    at: usize,
    /// The path and the query, as sent.
    sent: &'t [u8],
    /// The path of an absolute form that has none: `/` or `*`.
    implied_path: Option<&'static [u8]>,
}

impl<'t> OriginForm<'t> {
    /// Reads `target`, a request target without its fragment.
    fn of(target: &'t [u8], method: &[u8]) -> Self {
        let as_sent = OriginForm { at: 0, sent: target, implied_path: None };
        if !target.first().is_some_and(u8::is_ascii_alphabetic) {
            return as_sent;
        }
        let scheme = target.iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')).count();
        let Some(rest) = target[scheme..].strip_prefix(b":") else {
            return as_sent;
        };
        if let Some(authority) = rest.strip_prefix(b"//") {
            let len = authority.iter().position(|&c| matches!(c, b'/' | b'?')).unwrap_or(authority.len());
            let sent = &authority[len..];
            let root: &[u8] = if method == b"OPTIONS" { b"*" } else { b"/" };
            let implied_path = matches!(sent.first(), None | Some(b'?')).then_some(root);
            OriginForm { at: scheme + 3 + len, sent, implied_path }
        } else if matches!(rest.first(), None | Some(b'/' | b'?')) {
            OriginForm { at: scheme + 1, sent: rest, implied_path: None }
        } else {
            as_sent
        }
    }
}

/// The cookies of a `Cookie` header: where the name and the value of each
/// are in it. The header is split at `;`; whitespace before a name and
/// after the last cookie is dropped, and a piece without `=` is a name
/// with an empty value (at the end of the name). A piece with a `=` and
/// nothing before it is a cookie with an empty name: its value is sent to
/// the application like any other. A piece with neither is skipped. Both
/// `REQUEST_COOKIES` and the audit log's hiding of cookie values read the
/// header with it.
pub(super) fn cookies(header: &[u8]) -> impl Iterator<Item = (Range<usize>, Range<usize>)> + '_ {
    let mut pieces = split_terminator(header, b';').peekable();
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
            let equals = piece.iter().position(|&c| c == b'=');
            let (name, value) = match equals {
                None => (0..len, len..len),
                Some(p) => (0..p, p + 1..len),
            };
            let blanks = piece[name.clone()].iter().take_while(|&&ch| is_space(ch)).count();
            if equals.is_some() || name.len() > blanks {
                return Some((at + blanks..at + name.end, at + value.start..at + value.end));
            }
        }
    })
}

/// The processor of the bodies with this `Content-Type`, whatever its
/// parameters. JSON and XML have none here: a rule chooses theirs.
fn processor_of_content_type(value: &[u8]) -> Option<BodyProcessor> {
    let is = |ty: &[u8]| value.get(..ty.len()).is_some_and(|start| start.eq_ignore_ascii_case(ty));
    if is(b"multipart/form-data") {
        Some(BodyProcessor::Multipart)
    } else if is(b"application/x-www-form-urlencoded") {
        Some(BodyProcessor::UrlEncoded)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {

    /// A request target as the rules get it: where its path and query
    /// start, the two as sent, and the path that stands for a missing one.
    fn origin(method: &str, target: &str) -> (usize, String, Option<&'static str>) {
        let form = super::OriginForm::of(target.as_bytes(), method.as_bytes());
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        assert_eq!(&target.as_bytes()[form.at..], form.sent, "{target}");
        (form.at, text(form.sent), form.implied_path.map(|p| std::str::from_utf8(p).unwrap()))
    }

    /// The path and the query of a target in absolute form are found as a
    /// server finds them. Before, the path started at the first `/` after
    /// `://`, wherever it was (in the query of `http://host?x=/index.php`,
    /// which asks for `/`), and only `REQUEST_URI` left the scheme and the
    /// host out: `REQUEST_FILENAME` of `http://host/admin` was all of it.
    #[test]
    fn the_origin_form_of_a_request_target() {
        // The absolute form: after the authority.
        assert_eq!(origin("GET", "http://www.example.org/%61dmin/users?x=1"), (22, "/%61dmin/users?x=1".into(), None));
        assert_eq!(origin("GET", "https://user@www.example.org:8443/a/b.php"), (33, "/a/b.php".into(), None));
        assert_eq!(origin("GET", "HTTP://[::1]:8080/x/y?q=1"), (17, "/x/y?q=1".into(), None));
        assert_eq!(origin("GET", "svn+ssh://host/x"), (14, "/x".into(), None));
        assert_eq!(origin("GET", "h2c://host/x"), (10, "/x".into(), None));
        assert_eq!(origin("GET", "http:///admin"), (7, "/admin".into(), None));
        // Without a path: `/`, or `*` for OPTIONS. A `/` of the query is
        // not a path.
        assert_eq!(origin("GET", "http://www.example.org?x=/index.php"), (22, "?x=/index.php".into(), Some("/")));
        assert_eq!(origin("GET", "http://www.example.org"), (22, "".into(), Some("/")));
        assert_eq!(origin("OPTIONS", "http://www.example.org?a=b"), (22, "?a=b".into(), Some("*")));
        assert_eq!(origin("OPTIONS", "http://www.example.org"), (22, "".into(), Some("*")));
        assert_eq!(origin("OPTIONS", "http://www.example.org/"), (22, "/".into(), None));
        assert_eq!(origin("options", "http://www.example.org"), (22, "".into(), Some("/")));

        // A scheme and no authority: what follows the colon, and no path
        // where there is none.
        assert_eq!(origin("GET", "http:/admin/users"), (5, "/admin/users".into(), None));
        assert_eq!(origin("GET", "HTTPS:/admin?x=/y"), (6, "/admin?x=/y".into(), None));
        assert_eq!(origin("GET", "foo:/admin"), (4, "/admin".into(), None));
        assert_eq!(origin("GET", "http:?a=b"), (5, "?a=b".into(), None));
        assert_eq!(origin("GET", "http:"), (5, "".into(), None));
        assert_eq!(origin("OPTIONS", "a:"), (2, "".into(), None));

        // As sent: the origin form itself, the other forms of RFC 9112,
        // and what only looks like a scheme.
        for (method, target) in [
            ("GET", "/redirect?u=http://www.example.org/admin"),
            ("GET", "//www.example.org/admin"),
            ("GET", "/"),
            ("GET", ""),
            ("OPTIONS", "*"),
            ("CONNECT", "www.example.org:443"),
            ("GET", "?x=a://b/index.php"),
            ("OPTIONS", "?a=b"),
            ("GET", "http:admin"),
            ("GET", "1http://www.example.org/admin"),
            ("GET", "ht_tp://www.example.org/admin"),
            ("GET", "://www.example.org/admin"),
            ("GET", "http%3A//www.example.org/admin"),
            ("GET", "index.php?u=http://www.example.org/admin"),
        ] {
            assert_eq!(origin(method, target), (0, target.to_string(), None), "{method} {target}");
        }
    }

    /// Without the port and the dots at its end, in lower case; an IPv6
    /// literal keeps its brackets.
    #[test]
    fn the_host_of_a_host_header() {
        let name = |host: &str| String::from_utf8(super::server_name(host.as_bytes()).into_owned()).unwrap();
        assert_eq!(name("admin.example.com"), "admin.example.com");
        assert_eq!(name("ADMIN.Example.com"), "admin.example.com");
        assert_eq!(name("Admin.Example.com:443"), "admin.example.com");
        assert_eq!(name("admin.example.com."), "admin.example.com");
        assert_eq!(name("admin.example.com..:8080"), "admin.example.com");
        assert_eq!(name("192.0.2.10:8080"), "192.0.2.10");
        assert_eq!(name("[2001:DB8::1]:8080"), "[2001:db8::1]");
        assert_eq!(name("[2001:db8::1]"), "[2001:db8::1]");
        // Without its closing bracket, all of it.
        assert_eq!(name("[2001:DB8::1"), "[2001:db8::1");
        assert_eq!(name(""), "");
        assert_eq!(name(":80"), "");
        assert_eq!(name("."), "");
        // Only ASCII letters have another case for a server.
        assert_eq!(name("\u{c9}.example"), "\u{c9}.example");
    }
}
