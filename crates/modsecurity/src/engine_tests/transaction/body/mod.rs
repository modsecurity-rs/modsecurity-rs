//! Request bodies through a transaction (each body processor is tested alone
//! in the `modsecurity-body` crate).

mod json;
mod multipart;
mod regression_dump;
#[cfg(feature = "libxml2")]
mod xml;
#[cfg(not(feature = "libxml2"))]
mod xml_disabled;

use crate::instance::ModSecurity;
use crate::rules_set::Rules;
use crate::transaction::{BodyProcessor, Transaction};

/// Runs a request with `headers` and `body` up to (and including) the
/// request body phase; `processor` mimics `ctl:requestBodyProcessor`.
fn run<'a>(
    ms: &'a ModSecurity,
    rules: &'a Rules,
    headers: &[(&[u8], &[u8])],
    body: &[u8],
    processor: Option<BodyProcessor>,
) -> Transaction<'a> {
    let mut t = Transaction::new(ms, rules, None);
    t.process_connection("200.249.12.31", 123, "200.249.12.31", 80);
    t.process_uri(b"/", b"POST", b"1.1");
    for (k, v) in headers {
        t.add_request_header(k, v);
    }
    t.process_request_headers();
    if let Some(p) = processor {
        t.body.chosen = Some(p);
    }
    t.append_request_body(body);
    t.process_request_body();
    t
}
