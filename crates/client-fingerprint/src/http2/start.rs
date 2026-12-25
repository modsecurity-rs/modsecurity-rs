//! What a connection starts with: the HTTP/2 preface, maybe after the PROXY
//! protocol header a load balancer put there.

pub(super) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// What the first bytes of a connection are.
#[derive(Debug, PartialEq)]
pub(super) enum Start {
    /// Too few to say.
    Incomplete,
    NotHttp2,
    /// An HTTP/2 preface, with the frames after it.
    Http2 {
        frames_at: usize,
    },
}

impl Start {
    /// What `bytes`, the first ones of a connection, are.
    pub(super) fn of(bytes: &[u8]) -> Self {
        let Some(preface_at) = proxy_header_len(bytes) else {
            return Start::Incomplete;
        };
        let rest = bytes.get(preface_at..).unwrap_or_default();
        if rest.starts_with(PREFACE) {
            Start::Http2 { frames_at: preface_at + PREFACE.len() }
        } else if PREFACE.starts_with(rest) {
            Start::Incomplete
        } else {
            Start::NotHttp2
        }
    }
}

/// The length of the PROXY protocol header (version 1 or 2) `bytes` start
/// with, 0 without one; `None` when it is not complete.
fn proxy_header_len(bytes: &[u8]) -> Option<usize> {
    const V1: &[u8] = b"PROXY ";
    const V1_MAX: usize = 107;
    const V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";

    let starts = |with: &[u8]| !bytes.is_empty() && bytes.iter().zip(with).all(|(a, b)| a == b);
    if starts(V1) {
        match bytes.iter().position(|&byte| byte == b'\n') {
            Some(end) => Some(end + 1),
            None if bytes.len() < V1_MAX => None,
            None => Some(0),
        }
    } else if starts(V2) {
        // The signature, the version, the family, and the length of the rest.
        let len = bytes.get(14..16)?;
        Some(16 + usize::from(u16::from_be_bytes([len[0], len[1]])))
    } else {
        Some(0)
    }
}
