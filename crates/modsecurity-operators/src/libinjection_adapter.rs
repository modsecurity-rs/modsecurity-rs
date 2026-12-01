//! The libinjection SQLi and XSS detectors, as `@detectSQLi` and
//! `@detectXSS` run them.
//!
//! libinjection is provided by the pure Rust `libinjection` crate
//! (vendored under `others/libinjection`). Its SQLi detector follows
//! libinjection's fingerprinting; its XSS detector is a different
//! (blocklist based) design, so `@detectXSS` verdicts can differ from the C
//! library on some inputs. The Rust detectors never report a parser error;
//! [`Detection::ParserError`] is for a detector that can (an operator is
//! built with its detector: `DetectSQLi::with_detector`).

/// What a detector says about an input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detection<F = ()> {
    /// No injection.
    Clean,
    /// An injection; for SQLi, with its libinjection fingerprint (e.g.
    /// `s&1o`).
    Attack(F),
    /// The detector's parser failed (`LIBINJECTION_RESULT_ERROR` in
    /// libinjection v4), handled in fail-safe mode as an attack.
    ParserError,
}

impl<F> Detection<F> {
    /// Whether the operator matches: on an attack and, to fail safe, on a
    /// parser error.
    pub fn is_malicious(&self) -> bool {
        !matches!(self, Detection::Clean)
    }

    /// The name of the result in the debug log.
    pub fn as_str(&self) -> &'static str {
        match self {
            Detection::Attack(_) => "attack-detected",
            Detection::Clean => "no-attack",
            Detection::ParserError => "parser-error",
        }
    }
}

/// Checks `input` for SQL injection.
pub fn detect_sqli(input: &[u8]) -> Detection<Vec<u8>> {
    match ::libinjection::detect_sqli(input) {
        Some(finding) => Detection::Attack(finding.fingerprint.as_bytes().to_vec()),
        None => Detection::Clean,
    }
}

/// Checks `input` for cross-site scripting.
pub fn detect_xss(input: &[u8]) -> Detection {
    match ::libinjection::detect_xss(input) {
        Some(_) => Detection::Attack(()),
        None => Detection::Clean,
    }
}

/// The input as shown in the libinjection debug messages: hex escaped and
/// limited to 80 characters. Only built when such a message is logged.
pub(crate) fn loggable_input(input: &[u8]) -> String {
    modsecurity_compat::chars::to_hex_limited(80, input, false)
}

/// An SQLi detector: what `@detectSQLi` asks.
pub type SqliDetector = fn(&[u8]) -> Detection<Vec<u8>>;
/// An XSS detector: what `@detectXSS` asks.
pub type XssDetector = fn(&[u8]) -> Detection;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::eval;
    use crate::{detect_sqli::DetectSQLi, detect_xss::DetectXSS};

    #[test]
    fn detectors() {
        assert_eq!(detect_sqli(b"1' OR '1'='1"), Detection::Attack(b"s&sos".to_vec()));
        assert_eq!(detect_sqli(b"hello"), Detection::Clean);
        assert!(detect_xss(b"<script>alert(1)</script>").is_malicious());

        // A detector whose parser fails: the operators match, to fail safe.
        assert!(eval(&DetectSQLi::with_detector(|_| Detection::ParserError), b"hello"));
        assert!(eval(&DetectXSS::with_detector(|_| Detection::ParserError), b"hello"));
        assert!(!eval(&DetectSQLi::new(), b"hello"));
        assert!(!eval(&DetectXSS::new(), b"hello"));
    }
}
