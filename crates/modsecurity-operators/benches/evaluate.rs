//! Each operator on its own, on values that do not match (what almost
//! every evaluation is) and on one that does, short and 4 KB.
//!
//! `cargo bench -p modsecurity-operators --bench evaluate [-- <filter>]`;
//! to compare a change: `-- --save-baseline before`, then
//! `-- --baseline before`.

use std::borrow::Cow;
use std::hint::black_box;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use modsecurity_native::{libxml2::Document, regex::MatchError};
use modsecurity_operators::{Context, Param, ResourceLookup, Resources, geo_lookup::GeoDb, instantiate};
use modsecurity_types::DebugSink;

/// A transaction that keeps nothing.
struct Nothing;

impl DebugSink for Nothing {
    fn debug_enabled(&self, _: u8) -> bool {
        false
    }
    fn debug(&self, _: u8, _: &str) {}
}

impl Context for Nothing {
    fn param<'p>(&self, param: &'p Param) -> Cow<'p, [u8]> {
        Cow::Borrowed(&param.literal)
    }
    fn captures(&self) -> bool {
        false
    }
    fn set_capture(&mut self, _: usize, _: &[u8]) {}
    fn offset(&mut self, offset: usize, len: usize) {
        black_box((offset, len));
    }
    fn geo_db(&self) -> Option<Arc<GeoDb>> {
        None
    }
    fn asn_db(&self) -> Option<Arc<GeoDb>> {
        None
    }
    fn set_geo(&mut self, _: &[u8], _: &[u8]) {}
    fn pcre_match_limit(&self) -> Option<NonZeroU32> {
        None
    }
    fn regex_compile_error(&mut self, _: &str) {}
    fn regex_search_error(&mut self, _: &str, _: MatchError, _: &str) {}
    fn httpbl_key(&self) -> &[u8] {
        b""
    }
    fn xml_document(&self) -> Option<(&Document, bool)> {
        None
    }
}

/// The operators below name no file.
struct NoFiles;

impl Resources for NoFiles {
    fn find(&self, _: &str, _: &str) -> ResourceLookup {
        ResourceLookup { path: None, looked_at: String::new() }
    }
    fn download(&self, _: &str) -> Result<Vec<u8>, String> {
        Err(String::new())
    }
}

/// An operator, its parameter, and a value it matches.
const OPERATORS: &[(&str, &str, &[u8])] = &[
    ("contains", "select", b"a select b"),
    ("detectSQLi", "", b"1' or '1'='1"),
    ("detectXSS", "", b"<script>alert(1)</script>"),
    ("ipMatch", "10.0.0.0/8,192.168.0.0/16", b"10.1.2.3"),
    ("pm", "select insert update delete union", b"a union b"),
    ("rx", r"(?i)\b(?:union\s+select|insert\s+into)\b", b"1 UNION select 2"),
    ("validateByteRange", "9,10,13,32-126", b"a\x01b"),
    ("validateUtf8Encoding", "", b"ab\xff"),
    ("verifyCC", r"\d{13,16}", b"cc 4111111111111111 x"),
    ("verifySSN", r"\d{3}-?\d{2}-?\d{4}", b"ssn 078-05-1120 x"),
];

fn bench(c: &mut Criterion) {
    let short = b"id=12345&name=john smith";
    let long: Vec<u8> = short.iter().copied().cycle().take(4096).collect();
    for &(name, param, matching) in OPERATORS {
        let op = instantiate(name, Param::from_text(param), "", &NoFiles).expect("an operator").expect("it builds");
        assert!(op.evaluate(&mut Nothing, matching), "{name}");
        assert!(!op.evaluate(&mut Nothing, &long), "{name}");
        let mut group = c.benchmark_group(name);
        for (what, value) in [("short", &short[..]), ("long", &long), ("match", matching)] {
            group.bench_with_input(BenchmarkId::from_parameter(what), value, |b, value| {
                b.iter(|| op.evaluate(&mut Nothing, black_box(value)))
            });
        }
        group.finish();
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_millis(200)).measurement_time(Duration::from_millis(700));
    targets = bench
}
criterion_main!(benches);
