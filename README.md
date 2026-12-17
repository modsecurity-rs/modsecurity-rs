# ModSecurity, in Rust

A Rust implementation of [libmodsecurity v3](https://github.com/owasp-modsecurity/ModSecurity),
the engine of the ModSecurity web application firewall. Give it a rule set
such as the [OWASP Core Rule Set](https://coreruleset.org) and the HTTP
traffic of your server, and it tells you which requests to block.

- **A drop-in replacement.** It builds `libmodsecurity.so.3` with the same
  C API (`msc_*`) and ABI, so existing connectors (ModSecurity-nginx, ...)
  use it without a change.
- **About 4× faster** than the C++ library on CRS, at every paranoia level,
  with less than half the memory ([benchmark](#benchmark)).
- **Memory safe.** The engine has no `unsafe` code; C libraries (PCRE2,
  libxml2, LMDB, ...) are reached through one small wrapper crate.
- **Tested against the original.** It passes the regression and unit suites
  of ModSecurity and the OWASP CRS regression suite through nginx, and its
  decisions are compared with the C++ library's on CRS traffic.
- **Honest about differences.** Where it behaves differently from C++, on
  purpose, [MIGRATION.md](MIGRATION.md) says what and why.

## Benchmark

The OWASP CRS 4.8 at paranoia levels 1 to 4, on the same requests, with the
C++ library (v3.0.17, `-O2`, PCRE2 with JIT, the same optional libraries)
and this one, through the C API:

| Rule set | C++ (req/s) | Rust (req/s) | Speedup | p99 C++ | p99 Rust |
|---|---:|---:|---:|---:|---:|
| CRS PL1 | 612 | 2,844 | **4.6×** | 29.8 ms | 4.7 ms |
| CRS PL2 | 396 | 1,687 | **4.3×** | 47.4 ms | 7.6 ms |
| CRS PL3 | 359 | 1,589 | **4.4×** | 55.0 ms | 8.6 ms |
| CRS PL4 | 366 | 1,532 | **4.2×** | 54.6 ms | 8.8 ms |
| One request (upstream benchmark), PL1 | 743 | 3,253 | **4.4×** | 3.2 ms | 0.9 ms |

The same work counted in CPU instructions per request (valgrind's
callgrind), which does not depend on how busy the machine is:

| Rule set | C++ | Rust | Ratio |
|---|---:|---:|---:|
| CRS PL1 | 14.5 M | 3.35 M | 4.3× |
| CRS PL2 | 21.5 M | 4.88 M | 4.4× |
| CRS PL3 | 24.4 M | 5.49 M | 4.5× |
| CRS PL4 | 24.8 M | 5.57 M | 4.4× |
| One request (upstream benchmark), PL1 | 10.8 M | 2.60 M | 4.1× |

| | C++ | Rust |
|---|---:|---:|
| Memory (RSS, CRS loaded) | 54 MB | 24 MB |
| Rule load time (CRS) | 87 ms | 94 ms |

- **Requests:** 60 requests (`test/differential/gen_requests.py`): ordinary
  pages and forms, SQL injection, XSS, path traversal, command injection and
  the other attack classes CRS covers, and every body processor (URL
  encoded, multipart, JSON, XML). Both libraries block the same requests
  and report the same rules on them (`test/differential/run.sh`).
- **Measured:** one thread pinned to one CPU, 10 rounds with the two
  libraries in turn; the table shows the median of each. On a laptop CPU
  (Intel Core Ultra 7 165U, under WSL2) the numbers vary by tens of percent
  between rounds: Rust was 2.8× to 6.7× faster in single rounds. The
  instruction counts do not vary, and give 4.1× to 4.5×.
- **Reproduce:**

  ```sh
  test/benchmark/build_variant.sh rust
  CPP_TREE=/path/to/ModSecurity-v3.0.17 CRS_DIR=/path/to/coreruleset \
    VARIANTS="cpp rust" SCENARIOS=all REPS=10 test/benchmark/run_library.sh
  ```

## Getting started

### Build

```sh
cargo build --release
```

You need Rust (stable) and a C compiler. With the default features, also
the libxml2 (2.14 or newer) development package; Lua and LMDB are built
from bundled sources, and PCRE2 too when it is not installed. ssdeep
(`@fuzzyHash`) is in Rust; with `--all-features` (or the
`compare-libfuzzy` feature of `modsecurity-operators`) the tests compare
it with libfuzzy, which then needs the ssdeep (`libfuzzy`) development
package. This
builds `target/release/libmodsecurity.so` (the C library) and the
`modsecurity` Rust crate.

### With nginx

Two ways:

- **Keep your connector.** Install `target/release/libmodsecurity.so` as
  `libmodsecurity.so.3` in place of the C++ library. The ModSecurity-nginx
  module (or any other connector) loads it as it is. This is how the CRS
  regression suite runs here.
- **Use the Rust module.** `connectors/nginx` is ModSecurity-nginx in Rust,
  one `.so` with the engine inside it, and the same `modsecurity*`
  directives. See [connectors/nginx/README.md](connectors/nginx/README.md).

Beside it, `connectors/nginx-fingerprint` gives the JA3, JA4 and HTTP/2
fingerprints of clients as nginx variables, without a patch to nginx or
OpenSSL. See
[connectors/nginx-fingerprint/README.md](connectors/nginx-fingerprint/README.md).

### From Rust

```rust
use modsecurity::inspection::Inspection;
use modsecurity::{ModSecurity, RulesBuilder};

let engine = ModSecurity::new();
let mut rules = RulesBuilder::new();
rules.load_from_uri("modsecurity.conf").ok();
// The rules transactions run: they do not change any more.
let rules = rules.build();

// Each step returns `Err(Blocked)` when the rules interrupt the exchange.
let outcome = (|| {
    let client = "10.0.0.7:51234".parse().unwrap();
    let server = "10.0.0.1:80".parse().unwrap();
    let head = Inspection::new(&engine, &rules).connection(client, server)?;
    let body = head.request_head(b"GET", b"/?id=1", b"1.1", [("Host", "example.com")])?;
    let response = body.finish()?;
    response.response_head(200, "HTTP 1.1", [("Content-Type", "text/html")])?.finish()
})();
if let Err(blocked) = outcome {
    println!("blocked with status {}", blocked.intervention().status);
}
```

With the `tower` feature, `modsecurity::middleware::ModSecurityLayer` puts
the firewall in front of any tower service (axum, hyper, ...): see
[examples/axum](examples/axum).

## Features

The optional parts are cargo features, on by default. The first six are
the optional dependencies of the C++ build; the last two are not in the
C++ library:

| Feature | What it enables |
|---|---|
| `libxml2` | XML request bodies, `@validateSchema`, `@validateDTD` |
| `lua` | `SecRuleScript`, Lua scripts in `@inspectFile` and transformations written in Lua (`t:lua:script.lua`) |
| `maxmind` | `@geoLookup`, with `SecGeoLookupDb` and `SecAsnLookupDb` (the autonomous system, not in the C++ library) |
| `lmdb` | persistent collections (`IP`, `SESSION`, `USER`, ...) shared between processes |
| `ssdeep` | `@fuzzyHash` |
| `https-client` | `SecRemoteRules`, the HTTPS audit log, remote `@pmFromFile` and `@ipMatchFromFile` lists |
| `audit-log-encryption` | parts of the JSON audit log encrypted to a public key (`SecAuditLogEncryptedParts`), and `modsec-audit-decrypt` |
| `openapi` | `SecOpenApiSpec`: requests validated against an OpenAPI document |

`--no-default-features` builds the core alone. Off by default: `redb` (the
persistent collections in a pure Rust store instead of LMDB), `http` and
`tower` (the Rust middleware), and `regex-dollar-endonly` (`$` in `@rx`
matches only at the end of the value, as with the C++ build option
`MODSEC_REGEX_DOLLAR_ENDONLY`).

## Testing

```sh
cargo test
```

runs the unit tests and the original ModSecurity regression and unit
suites. `test/crs/run.sh` runs the OWASP CRS regression suite through
nginx, and `test/differential/run.sh` compares the outputs with the C++
library's on CRS traffic. [CLAUDE.md](CLAUDE.md) has the full checklist for
a change.

## Learn more

- [ARCHITECTURE.md](ARCHITECTURE.md): how the code is organised, and what
  happens to a request
- [MIGRATION.md](MIGRATION.md): what differs from the C++ library, and why
- [REFACTORING.md](REFACTORING.md): the design history
- [docs/audit-log-encryption.md](docs/audit-log-encryption.md): the audit
  log with the request data encrypted to a public key
- [docs/challenge.md](docs/challenge.md): a JavaScript challenge that keeps
  clients that run no JavaScript (scripts, scanners, scrapers) away
  (`CHALLENGE_TOKEN`, `@verifyChallenge`, and the rules of
  `rules/challenge.conf`)
- [docs/crs-light.md](docs/crs-light.md): a lighter OWASP CRS at
  paranoia level 1, generated from a CRS checkout by `crs-light/build.py`
- [docs/lua-transformation.md](docs/lua-transformation.md): transformations
  written in Lua (`t:lua:script.lua`)
- [docs/openapi.md](docs/openapi.md): requests validated against an
  OpenAPI document (`SecOpenApiSpec`, and the rules of
  `rules/openapi.conf`)
- [PLAN.md](PLAN.md): open questions and what was decided against

## License

Apache License 2.0 (see [LICENSE](LICENSE)).
