# Fuzzing

libFuzzer targets for [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
(nightly Rust, `cargo install cargo-fuzz`). This directory is its own
workspace.

| Target | Input | Exercises |
|---|---|---|
| `seclang` | a configuration | the SecLang grammar and every directive, operator and action constructor |
| `seclang_syntax` | a configuration | the SecLang grammar alone (`modsecurity-seclang`), without the engine (through the renderer of its snapshot tests): no panic, every span inside its statement and in order, and reading at once or statement by statement agree (the same statements, or an error both ways) |
| `transaction` | a request and response (`arbitrary`) | URI, header and cookie parsing, every transformation and the input-sensitive operators on every request variable, macros and `setvar`, response inspection, logging |
| `body` | a request body | the URL-encoded, JSON, XML (also parsed into `ARGS`) and multipart body processors, with and without saved uploads (`SecTmpSaveUploadedFiles`, written to `modsecurity-fuzz-uploads` in the temporary directory and deleted with their transaction), with the body appended in pieces |
| `openapi` | a document (one byte: OpenAPI 3.0 or 3.1) and a request as text | the OpenAPI validator (`SecOpenApiSpec`) on the documents of `openapi/`: path matching, every parameter location and style, JSON, form and XML bodies against their schemas, and the `OPENAPI_*` variables |
| `libinjection` | a value | the SQLi and XSS detectors alone (`crates/libinjection`), which `transaction` reaches only through two rules: no panic, a finding that can be written, and no finding in a value of letters and digits, on which the engine relies to skip such values |
| `transformations` | a value | every transformation, with and without a unicode map: no panic, and each keeps what it says of itself (`leaves_unchanged`, `keeps_plain`), on which the engine relies to skip work |

`seclang` skips configurations that would read or write files or use the
network when loaded (`Include`, `SecRemoteRules`, logs, `...FromFile`,
scripts, DTD/schema validation, ...): the fuzzer must not write files or
make requests.

## Running

```sh
cd fuzz
cargo +nightly fuzz run -O seclang -- -fork=3 -max_total_time=900
cargo +nightly fuzz run -O seclang_syntax -- -fork=3 -max_total_time=900
cargo +nightly fuzz run -O transaction -- -dict=transaction.dict -fork=3 -max_total_time=900
cargo +nightly fuzz run -O body -- -dict=transaction.dict -fork=3 -max_total_time=900
cargo +nightly fuzz run -O openapi -- -dict=openapi.dict -fork=3 -max_total_time=900
cargo +nightly fuzz run -O transformations -- -fork=3 -max_total_time=900 -max_len=4096
cargo +nightly fuzz run -O libinjection -- -dict=transaction.dict -fork=3 -max_total_time=900 -max_len=4096
```

Add `-ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1` to keep going
after a finding; findings are written to `artifacts/<target>/` and replayed
with `cargo +nightly fuzz run -O <target> artifacts/<target>/<file>`.

Inputs that found bugs are kept in `regressions/<target>/`. `cargo test`
replays those of `body` and `seclang`
(`crates/modsecurity/tests/fuzz_regressions.rs`), of `transformations`
(`crates/modsecurity-transformations/tests/fuzz_regressions.rs`), of
`seclang_syntax` (`crates/modsecurity-seclang/tests/fuzz_regressions.rs`)
and of `libinjection` (`crates/libinjection/tests/fuzz_regressions.rs`);
the code of these five targets is in `src/`. Those of `transaction` and `openapi`
are replayed by hand:
`cargo +nightly fuzz run -O transaction regressions/transaction/*`.

Seeds: the corpus directories (`corpus/<target>/`, not versioned) start
empty. Useful seeds are the statements of OWASP CRS and of the regression
tests for `seclang` and `seclang_syntax`, and the request bodies of the regression tests (with
the kind byte and a piece size in front, and the multipart boundary
rewritten to `XyZ`) for `body`.

`cargo +nightly fuzz coverage <target>` and `llvm-cov report` (from the
nightly `llvm-tools` component) show what a corpus reaches.
