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
use modsecurity_log::DebugSink;
use modsecurity_native::{libxml2::Document, regex::MatchError};
use modsecurity_operators::{
    Context, DetectSQLi, DetectXSS, IpMatch, Number, Operator, Param, Pm, Rx, Text, TextMatch, ValidateByteRange,
    ValidateUtf8Encoding, VerifyNumber, geo_lookup::GeoDb,
};

/// A transaction that keeps nothing.
struct Nothing;

impl DebugSink for Nothing {
    fn debug_enabled(&self, _: u8) -> bool {
        false
    }
    fn debug(&self, _: u8, _: &str) {}
}

impl Context for Nothing {
    fn expand<'p>(&self, param: &'p Param) -> Cow<'p, [u8]> {
        Cow::Borrowed(&param.literal)
    }
    fn wants_captures(&self) -> bool {
        false
    }
    fn set_capture(&mut self, _: usize, _: &[u8]) {}
    fn record_match(&mut self, start: usize, len: usize) {
        black_box((start, len));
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
    fn report_invalid_regex(&mut self, _: &str) {}
    fn report_failed_search(&mut self, _: &str, _: MatchError, _: &str) {}
    fn httpbl_key(&self) -> &[u8] {
        b""
    }
    fn xml_document(&self) -> Option<(&Document, bool)> {
        None
    }
}

fn bench(c: &mut Criterion) {
    let param = Param::from_text;
    // An operator and a value it matches.
    let operators: [(Box<dyn Operator>, &[u8]); 10] = [
        (Box::new(Text::new(TextMatch::Contains, param("select"))), b"a select b"),
        (Box::new(DetectSQLi::new()), b"1' or '1'='1"),
        (Box::new(DetectXSS::new()), b"<script>alert(1)</script>"),
        (Box::new(IpMatch::new(param("10.0.0.0/8,192.168.0.0/16")).unwrap()), b"10.1.2.3"),
        (Box::new(Pm::new(param("select insert update delete union"))), b"a union b"),
        (Box::new(Rx::new(param(r"(?i)\b(?:union\s+select|insert\s+into)\b"), false).unwrap()), b"1 UNION select 2"),
        (Box::new(ValidateByteRange::new(param("9,10,13,32-126")).unwrap()), b"a\x01b"),
        (Box::new(ValidateUtf8Encoding), b"ab\xff"),
        (Box::new(VerifyNumber::new(Number::Cc, param(r"\d{13,16}")).unwrap()), b"cc 4111111111111111 x"),
        (Box::new(VerifyNumber::new(Number::Ssn, param(r"\d{3}-?\d{2}-?\d{4}")).unwrap()), b"ssn 078-05-1120 x"),
    ];
    let short = b"id=12345&name=john smith";
    let long: Vec<u8> = short.iter().copied().cycle().take(4096).collect();
    for (op, matching) in operators {
        let name = op.name();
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
