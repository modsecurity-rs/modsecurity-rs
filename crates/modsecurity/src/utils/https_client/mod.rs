//! A minimal HTTP(S) client used by `SecRemoteRules`, the remote
//! `@pmFromFile`/`@ipMatchFromFile` resources and the HTTPS audit log
//! writer. Without the `https-client` feature every request fails.

use std::time::Duration;

#[cfg(feature = "https-client")]
mod agent;
#[cfg(not(feature = "https-client"))]
mod disabled;

#[cfg(feature = "https-client")]
pub use self::agent::HttpsAgent;
#[cfg(not(feature = "https-client"))]
pub use self::disabled::HttpsAgent;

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
