//! Rule evaluation: one phase with 100 copies of a rule, for the kinds of
//! rules OWASP CRS is made of. The time of a rule is that of the case
//! divided by 100.
//!
//! `cargo bench -p modsecurity --bench rules [-- <filter>]`; to compare a change:
//! `-- --save-baseline before`, then `-- --baseline before`.

use std::time::Duration;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use modsecurity::{ModSecurity, RulesBuilder, Transaction};

const COPIES: usize = 100;

/// The cases: a name, and a rule whose `ID` is the number of the copy.
const CASES: [(&str, &str); 8] = [
    // An attack no value has: what most rules do on most requests.
    (
        "no match",
        r#"SecRule ARGS|ARGS_NAMES|REQUEST_HEADERS "@rx (?i)<script[^>]*>" "id:ID,phase:1,block,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase,msg:'XSS',setvar:tx.score=+5""#,
    ),
    // Each value goes through the operator: it matches a plain one too.
    ("no match, plain values", r#"SecRule ARGS "@rx ^zz" "id:ID,phase:1,pass,t:none,t:lowercase""#),
    // The paranoia level checks and the defaults of the CRS.
    ("tx test", r#"SecRule TX:level "@lt 1" "id:ID,phase:1,pass,nolog,skipAfter:END""#),
    // As the CRS writes it: set in lower case, read in capitals.
    ("tx test, capitals", r#"SecRule TX:LEVEL "@lt 1" "id:ID,phase:1,pass,nolog,skipAfter:END""#),
    ("tx count", r#"SecRule &TX:level "@eq 0" "id:ID,phase:1,pass,nolog,setvar:tx.level=1""#),
    (
        "match, reported",
        r#"SecRule ARGS:q "@contains select" "id:ID,phase:1,pass,log,t:none,t:lowercase,msg:'SQL',logdata:'%{MATCHED_VAR} in %{MATCHED_VAR_NAME}',tag:'attack-sqli',tag:'paranoia-level/1',severity:'CRITICAL',setvar:'tx.score=+5'""#,
    ),
    (
        "match, not reported",
        r#"SecRule ARGS:q "@contains select" "id:ID,phase:1,pass,nolog,t:none,t:lowercase,tag:'attack-sqli',tag:'paranoia-level/1',setvar:'tx.score=+5'""#,
    ),
    (
        "chain",
        "SecRule REQUEST_METHOD \"@rx ^(?:GET|HEAD)$\" \"id:ID,phase:1,pass,t:none,msg:'body',chain\"\n\
         SecRule REQUEST_HEADERS:Host \"!@rx ^www\" \"t:none,setvar:'tx.score=+5'\"",
    ),
];

fn request<'a>(ms: &'a ModSecurity, rules: &'a modsecurity::Rules) -> Transaction<'a> {
    let mut t = Transaction::new(ms, rules, None);
    t.process_connection("192.0.2.1", 40000, "192.0.2.2", 80);
    let uri = b"/search?q=1%27+UNION+SELECT+a&page=2&lang=en&sort=price&order=desc&session=8f14e45fceea167a5a36";
    t.process_uri(uri, b"GET", b"1.1");
    t.add_request_header(b"Host", b"www.example.com");
    t.add_request_header(b"User-Agent", b"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0");
    t.add_request_header(b"Accept", b"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
    t.add_request_header(b"Accept-Language", b"en-US,en;q=0.5");
    t.add_request_header(b"Cookie", b"id=8f14e45fceea167a; theme=dark");
    t
}

fn bench(c: &mut Criterion) {
    let ms = ModSecurity::new();
    let mut group = c.benchmark_group("rules");
    group.throughput(Throughput::Elements(COPIES as u64));
    for (name, rule) in CASES {
        let mut config = "SecRuleEngine On\nSecAction \"id:1000,phase:1,pass,nolog,setvar:tx.level=1\"\n".to_string();
        for n in 1..=COPIES {
            config += &rule.replace("ID", &n.to_string());
            config.push('\n');
        }
        config += "SecMarker END\n";
        let mut rules = RulesBuilder::new();
        rules.load(&config).expect("the rules load");
        let rules = rules.build();
        group.bench_function(name, |b| {
            b.iter_batched_ref(|| request(&ms, &rules), |t| t.process_request_headers(), BatchSize::SmallInput)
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
