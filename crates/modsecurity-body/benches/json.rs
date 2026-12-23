//! The arguments of a JSON body: a call of an API, a list of 300 of them,
//! one long text, and the text with an escape in each line.
//!
//! `cargo bench -p modsecurity-body --bench json [-- <filter>]`; to compare a change:
//! `-- --save-baseline before`, then `-- --baseline before`.

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use modsecurity_body::json::parse;

fn bench(c: &mut Criterion) {
    let call = r#"{"user":{"id":18231,"name":"Dana Smith","email":"dana@example.com","active":true},"items":[{"sku":"A-1","qty":2,"price":19.99},{"sku":"B-7","qty":1,"price":5}],"note":"please ring\nthe bell","coupon":null}"#;
    let line = "The quick brown fox jumps over the lazy dog.";
    let mut group = c.benchmark_group("json");
    for (name, body) in [
        ("call", call.to_string()),
        ("list", format!("[{}]", [call; 300].join(","))),
        ("text", format!("{{\"text\":\"{}\"}}", [line; 1400].join(" "))),
        ("escapes", format!("{{\"text\":\"{}\"}}", [line; 1400].join("\\n"))),
    ] {
        group.throughput(Throughput::Bytes(body.len() as u64));
        group.bench_function(name, |b| {
            b.iter(|| {
                parse(black_box(body.as_bytes()), None, |name, value, _| {
                    black_box((name, value));
                    true
                })
            })
        });
    }
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_millis(300)).measurement_time(Duration::from_secs(1));
    targets = bench
}
criterion_main!(benches);
