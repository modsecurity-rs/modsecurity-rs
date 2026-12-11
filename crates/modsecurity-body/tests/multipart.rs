//! The multipart parser alone, against a recording context: for each of
//! the bodies below, everything the parser reports (variables with their
//! offsets, debug log lines, results, temporary files) must be what
//! `tests/data/multipart.trace` says. That file was written by the parser
//! before its internals were reworked; `UPDATE_TRACE=1 cargo test -p
//! modsecurity-body --test multipart` rewrites it, for a deliberate change.

mod support;

use modsecurity_body::multipart;
use support::cases;

support::recorder_for!(multipart, trace);

/// The cases with a different mistake in the headers of each part. Such
/// a mistake ends the parsing, so each part is parsed as a body of its
/// own.
const A_PART_AT_A_TIME: [&str; 4] =
    ["filename star errors", "quoting", "content-disposition errors", "part header errors"];

/// The parts of `body`, each as a whole body.
fn one_body_for_each_part(body: &[u8]) -> Vec<Vec<u8>> {
    let text = std::str::from_utf8(body).expect("a body of text");
    let parts = text.strip_prefix("--XyZ\r\n").and_then(|text| text.strip_suffix("--XyZ--\r\n")).expect("boundaries");
    parts.split("--XyZ\r\n").map(|part| format!("--XyZ\r\n{part}--XyZ--\r\n").into_bytes()).collect()
}

#[test]
fn traces() {
    let mut text = String::new();
    for (name, header, body, uploads) in cases() {
        text.push_str(&format!("=== {name}\n"));
        if A_PART_AT_A_TIME.contains(&name) {
            for (n, body) in one_body_for_each_part(&body).iter().enumerate() {
                text.push_str(&format!("--- part {}\n{}", n + 1, trace(&header, body, uploads, false)));
            }
        } else {
            text.push_str(&trace(&header, &body, uploads, name == "broken upload directory"));
        }
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/multipart.trace");
    if std::env::var_os("UPDATE_TRACE").is_some() {
        std::fs::write(path, &text).expect("writing the trace");
    }
    let expected = std::fs::read_to_string(path).expect("tests/data/multipart.trace");
    for (n, (got, want)) in text.lines().zip(expected.lines()).enumerate() {
        assert_eq!(got, want, "line {} of the trace", n + 1);
    }
    assert_eq!(text.lines().count(), expected.lines().count(), "length of the trace");
}

/// A carriage return that does not fit in a full buffer is looked at again
/// with the next one, and counted once: the offsets after it are where the
/// data is in the body.
#[test]
fn offsets_after_a_held_back_carriage_return() {
    let (_, header, body, uploads) = cases().into_iter().find(|(name, ..)| *name == "long file line").unwrap();
    let start = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let size = body.len() - start - b"\r\n--XyZ--\r\n".len();
    let trace = trace(&header, &body, uploads, false);
    let line = format!("add FilesSizes f = {size} @{}+{size}", 2000 + start);
    assert!(trace.lines().any(|l| l == line), "{line}");
}
