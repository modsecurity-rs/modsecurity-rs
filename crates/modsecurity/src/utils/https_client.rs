//! A minimal HTTP(S) client used by `SecRemoteRules`, the remote
//! `@pmFromFile`/`@ipMatchFromFile` resources and the HTTPS audit log
//! writer. Built on `ureq` with rustls (the `https-client` feature), which
//! trusts the certificates the platform trusts, as libcurl does.

use std::time::Duration;

/// What a request sends besides its URL.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(not(feature = "https-client"), allow(dead_code))] // Nothing is sent without the client.
pub struct Request<'a> {
    /// The value of the `ModSec-key` header.
    pub key: Option<&'a str>,
    /// A body to POST, and its content type. Without one the request is a
    /// GET.
    pub body: Option<(&'a [u8], &'a str)>,
}

/// How long a download made when the rules load may take (a remote rule
/// set, a remote list): the whole request, from the connection to the
/// last byte of the answer.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Fetches `uri` with a connection of its own, in [`DOWNLOAD_TIMEOUT`] at
/// most. See [`HttpsAgent::fetch`].
pub fn fetch(uri: &str, request: Request<'_>) -> Result<Vec<u8>, String> {
    HttpsAgent::new(DOWNLOAD_TIMEOUT).fetch(uri, request)
}

/// The connections of HTTPS requests: its TLS configuration (the
/// platform's trust store, loaded once) and the connections it keeps open
/// between requests. A writer that sends many requests keeps one (the HTTPS
/// audit log); [`fetch`] makes one for a single request.
///
/// It opens no connection until the first request, so one made before a
/// process forks (nginx loads its configuration, then starts its workers)
/// shares no connection with the children.
#[derive(Debug)]
pub struct HttpsAgent {
    #[cfg(feature = "https-client")]
    agent: ureq::Agent,
}

impl HttpsAgent {
    /// An agent whose every request fails when it is not done in
    /// `timeout`, from the connection to the last byte of the answer. A
    /// server that accepts a connection and never answers would hold the
    /// caller for good otherwise, and the caller of the audit log writer is
    /// the thread that serves requests.
    #[cfg(feature = "https-client")]
    pub fn new(timeout: Duration) -> Self {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

        // rustls speaks TLS 1.2 and 1.3 only; certificates are checked
        // against the platform's trust store. A proxy is taken from the
        // environment (`https_proxy`, ...), as libcurl takes it.
        let tls = TlsConfig::builder().provider(TlsProvider::Rustls).root_certs(RootCerts::PlatformVerifier).build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .user_agent("ModSecurity3")
            .http_status_as_error(true)
            .timeout_global(Some(timeout))
            .build()
            .new_agent();
        HttpsAgent { agent }
    }

    #[cfg(not(feature = "https-client"))]
    pub fn new(_timeout: Duration) -> Self {
        HttpsAgent {}
    }

    /// The body of the response to a GET of `uri`, or to a POST of the
    /// request's body. An HTTP error status fails it too; the error says
    /// why.
    #[cfg(feature = "https-client")]
    pub fn fetch(&self, uri: &str, request: Request<'_>) -> Result<Vec<u8>, String> {
        self.perform(uri, request).map_err(|e| e.to_string())
    }

    /// Without the HTTPS client nothing can be fetched.
    #[cfg(not(feature = "https-client"))]
    pub fn fetch(&self, _uri: &str, _request: Request<'_>) -> Result<Vec<u8>, String> {
        Err("Not compiled with HTTPS client support".to_string())
    }

    #[cfg(feature = "https-client")]
    fn perform(&self, uri: &str, request: Request<'_>) -> Result<Vec<u8>, ureq::Error> {
        let server_id = crate::server_id::server_id();
        let status = crate::instance::MODSECURITY_VERSION_NUM.to_string();
        let headers =
            [("ModSec-unique-id", Some(server_id)), ("ModSec-status", Some(&status)), ("ModSec-key", request.key)];
        let headers = headers.into_iter().filter_map(|(name, value)| Some((name, value?)));
        let mut response = match request.body {
            None => headers.fold(self.agent.get(uri), |r, (name, value)| r.header(name, value)).call()?,
            Some((body, content_type)) => headers
                .fold(self.agent.post(uri), |r, (name, value)| r.header(name, value))
                .header("Content-Type", content_type)
                .send(body)?,
        };
        // The whole body, whatever its size (ureq limits it to 10 MB by
        // default; a rule set or a list can be larger).
        response.body_mut().with_config().limit(u64::MAX).read_to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "https-client"))]
    #[test]
    fn nothing_is_fetched_without_the_client() {
        assert_eq!(
            fetch("https://localhost/", Request::default()).unwrap_err(),
            "Not compiled with HTTPS client support"
        );
    }

    /// A server for one request: answers `status` with `body`, and gives
    /// back the request it read (head and body).
    #[cfg(feature = "https-client")]
    fn serve_once(status: &str, body: Vec<u8>) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/rules.conf", listener.local_addr().unwrap());
        let status = status.to_string();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            // The head, then as much body as its Content-Length says.
            loop {
                let n = stream.read(&mut buf).unwrap();
                request.extend_from_slice(&buf[..n]);
                let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |v| v.trim().parse::<usize>().unwrap());
                if request.len() >= end + 4 + length || n == 0 {
                    break;
                }
            }
            let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
            request
        });
        (url, server)
    }

    /// A GET sends the `ModSec-*` headers and the user agent, and the
    /// whole body is kept, beyond `ureq`'s default limit of 10 MB.
    #[cfg(feature = "https-client")]
    #[test]
    fn download() {
        let body = vec![b'x'; 11 << 20];
        let (url, server) = serve_once("200 OK", body.clone());
        let fetched = fetch(&url, Request { key: Some("secret"), body: None }).unwrap();
        assert!(fetched == body);
        let request = String::from_utf8(server.join().unwrap()).unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get /rules.conf http/1.1\r\n"), "{request}");
        for header in
            ["modsec-key: secret", "modsec-status: 30170100", "user-agent: modsecurity3", "modsec-unique-id: "]
        {
            assert!(request.contains(header), "{header} in {request}");
        }
    }

    /// A server that accepts the connection and never answers does not
    /// hold the caller beyond the agent's timeout. (No timeout was set:
    /// an audit log server in that state held an nginx worker for good.)
    #[cfg(feature = "https-client")]
    #[test]
    fn a_server_that_never_answers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/log", listener.local_addr().unwrap());
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let connection = listener.accept().unwrap();
            // Kept open, unanswered, until the client gave up.
            let _ = wait.recv();
            drop(connection);
        });
        let started = std::time::Instant::now();
        let agent = HttpsAgent::new(Duration::from_millis(300));
        let error = agent.fetch(&url, Request { key: None, body: Some((b"{}", "application/json")) }).unwrap_err();
        assert!(error.contains("timeout"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        drop(done);
        server.join().unwrap();
    }

    /// The requests made with one agent share its connection: the server
    /// accepts one connection and answers two posts on it.
    #[cfg(feature = "https-client")]
    #[test]
    fn an_agent_keeps_its_connection() {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/log", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            drop(listener);
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut bodies = Vec::new();
            for _ in 0..2 {
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                bodies.push(body);
                writer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
            }
            bodies
        });
        let agent = HttpsAgent::new(DOWNLOAD_TIMEOUT);
        for entry in [&b"first"[..], b"second"] {
            agent.fetch(&url, Request { key: None, body: Some((entry, "application/json")) }).unwrap();
        }
        assert_eq!(server.join().unwrap(), [b"first".to_vec(), b"second".to_vec()]);
    }

    /// A request body is POSTed with its type, without `Expect:
    /// 100-continue`.
    #[cfg(feature = "https-client")]
    #[test]
    fn post() {
        let (url, server) = serve_once("200 OK", b"ok".to_vec());
        fetch(&url, Request { key: None, body: Some((b"{\"a\":1}", "application/json")) }).unwrap();
        let request = String::from_utf8(server.join().unwrap()).unwrap();
        let lower = request.to_ascii_lowercase();
        assert!(lower.starts_with("post /rules.conf http/1.1\r\n"), "{request}");
        assert!(lower.contains("content-type: application/json\r\n"), "{request}");
        assert!(!lower.contains("expect:"), "{request}");
        assert!(request.ends_with("\r\n\r\n{\"a\":1}"), "{request}");
    }

    /// An HTTP error status fails the download, as a scheme the client
    /// does not know does.
    #[cfg(feature = "https-client")]
    #[test]
    fn failures() {
        let (url, server) = serve_once("404 Not Found", b"missing".to_vec());
        let error = fetch(&url, Request::default()).unwrap_err();
        assert!(error.contains("404"), "{error}");
        server.join().unwrap();

        assert!(!fetch("nosuchscheme://localhost/", Request::default()).unwrap_err().is_empty());
    }
}
