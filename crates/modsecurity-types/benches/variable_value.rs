//! What the engine does with a [`VariableValue`]: makes it from a header or
//! an argument, copies it for each rule that looks at it, and rarely
//! changes it. Values of 16 bytes (most) and of 4 KB.
//!
//! `cargo bench -p modsecurity-types --bench variable_value [-- <filter>]`; to compare a change:
//! `-- --save-baseline before`, then `-- --baseline before`.

use std::hint::black_box;
use std::time::Duration;

use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use modsecurity_types::{VariableOrigin, VariableValue};

fn make(value: &[u8]) -> VariableValue {
    let mut v = VariableValue::with_collection(b"REQUEST_HEADERS", b"User-Agent", value);
    v.add_origin(VariableOrigin { offset: 10, length: value.len() });
    v
}

fn bench(c: &mut Criterion) {
    for len in [16, 4096] {
        let (old, new) = (vec![b'a'; len], vec![b'b'; len]);
        let v = make(&old);
        c.bench_with_input(BenchmarkId::new("make", len), &old, |b, old| b.iter(|| make(black_box(old))));
        c.bench_with_input(BenchmarkId::new("copy", len), &v, |b, v| b.iter(|| black_box(v).clone()));
        c.bench_with_input(BenchmarkId::new("set_value", len), &new, |b, new| {
            b.iter_batched_ref(|| make(&old), |v| v.set_value(black_box(new)), BatchSize::SmallInput)
        });
        c.bench_with_input(BenchmarkId::new("set_value_of_a_copy", len), &new, |b, new| {
            b.iter_batched_ref(|| v.clone(), |v| v.set_value(black_box(new)), BatchSize::SmallInput)
        });
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_millis(300)).measurement_time(Duration::from_secs(1));
    targets = bench
}
criterion_main!(benches);
