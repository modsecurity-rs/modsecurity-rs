//! What the rules of a transaction do with `TX`, with as many variables as
//! OWASP CRS sets: fill it (its `setvar`s of phase 1), read one, change one.
//!
//! `cargo bench -p modsecurity-collections --bench tx [-- <filter>]`; to compare a change:
//! `-- --save-baseline before`, then `-- --baseline before`.

use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use modsecurity_collections::KeyExclusions;
use modsecurity_collections::tx::TxVariables;

/// Names as those of CRS, in the order they are set.
fn names() -> Vec<String> {
    let mut names = Vec::new();
    for setting in ["crs_setup_version", "blocking_paranoia_level", "detection_paranoia_level", "sampling_percentage"] {
        names.push(setting.to_string());
    }
    for limit in ["max_num_args", "arg_name_length", "arg_length", "total_arg_length", "max_file_size"] {
        names.push(limit.to_string());
    }
    for allowed in ["methods", "request_content_type", "http_versions", "request_content_type_charset"] {
        names.push(format!("allowed_{allowed}"));
    }
    for attack in ["sql_injection", "xss", "rfi", "lfi", "rce", "php_injection", "http_violation", "session_fixation"] {
        names.push(format!("{attack}_score"));
    }
    for direction in ["inbound", "outbound"] {
        for kind in ["blocking", "detection"] {
            for level in 1..=4 {
                names.push(format!("{kind}_{direction}_anomaly_score_pl{level}"));
            }
        }
    }
    names
}

fn filled(names: &[String]) -> TxVariables {
    let mut tx = TxVariables::default();
    for name in names {
        tx.set(name.as_bytes(), b"0");
    }
    tx
}

fn bench(c: &mut Criterion) {
    let names = names();
    let mut tx = filled(&names);
    c.bench_function("fill", |b| b.iter(|| filled(black_box(&names))));
    c.bench_function("get_every", |b| {
        b.iter(|| names.iter().filter(|name| tx.get(black_box(name).as_bytes()).is_some()).count())
    });
    c.bench_function("get_missing", |b| b.iter(|| tx.get(black_box(b"inbound_anomaly_score")).is_some()));
    c.bench_function("resolve", |b| {
        let mut out = Vec::new();
        b.iter(|| {
            out.clear();
            tx.resolve(black_box(b"detection_paranoia_level"), &mut out, &KeyExclusions::default());
        })
    });
    c.bench_function("resolve_names", |b| {
        let mut out = Vec::new();
        b.iter(|| {
            out.clear();
            tx.resolve_names(None, &mut out, &KeyExclusions::default());
        })
    });
    c.bench_function("set_again", |b| b.iter(|| tx.set(black_box(b"xss_score"), b"5")));
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_millis(300)).measurement_time(Duration::from_secs(1));
    targets = bench
}
criterion_main!(benches);
