# Building and using the library

## Build

```sh
cargo build --release
```

You need stable Rust, a C compiler and the libxml2 development package
(2.14 or newer). Lua, LMDB and, when it is not installed, PCRE2 are built
from bundled sources. `--all-features` also needs libfuzzy (the ssdeep
development package), which the tests compare `@fuzzyHash` with. The
result is `target/release/libmodsecurity.so` (the C library) and the
`modsecurity` Rust crate.

To use it in place of the C++ library, install `libmodsecurity.so` as
`libmodsecurity.so.3`; ModSecurity-nginx and the other connectors load it
as they are. The nginx module of this repository, which has the engine
inside, is built as described in
[connectors/nginx/README.md](../connectors/nginx/README.md).

## Cargo features

On by default:

| Feature | Enables |
|---|---|
| `libxml2` | XML bodies, `@validateSchema`, `@validateDTD` |
| `lua` | `SecRuleScript`, Lua in `@inspectFile`, transformations in Lua (`t:lua:script.lua`) |
| `maxmind` | `@geoLookup` (`SecGeoLookupDb`, and `SecAsnLookupDb` for the autonomous system) |
| `lmdb` | persistent collections (`IP`, `SESSION`, `USER`, ...) shared between processes |
| `ssdeep` | `@fuzzyHash` |
| `https-client` | `SecRemoteRules`, the HTTPS audit log, remote `@pmFromFile` and `@ipMatchFromFile` lists |
| `audit-log-encryption` | parts of the JSON audit log encrypted to a public key (`SecAuditLogEncryptedParts`), and `modsec-audit-decrypt` |
| `openapi` | `SecOpenApiSpec`: requests checked against an OpenAPI document |
| `jwt` | `SecJwt`: the JSON Web Tokens of requests verified |
| `pcre2` | the regular expressions are PCRE2's; without it, see [below](#regular-expressions-without-pcre2) |

The first six are the optional dependencies of the C++ build; the last three
are not in the C++ library, or not optional there. Off by default: `redb` (persistent collections
in a pure Rust store instead of LMDB), `http` and `tower` (the Rust
middleware), and `regex-dollar-endonly` (`$` in `@rx` matches only at the
end of the value, as with the C++ build option
`MODSEC_REGEX_DOLLAR_ENDONLY`). `--no-default-features` builds the core
alone; add `--features pcre2` to keep PCRE2 in it.

## Regular expressions without PCRE2

A build without the feature `pcre2` uses the Rust crate
[fancy-regex](https://docs.rs/fancy-regex), and no C library for regular
expressions (for example, for WebAssembly). It loads every rule of OWASP
CRS. It is another engine, though, and rules written for PCRE2 can need a
change: read this before you use such a build.

**The same spelling, another meaning.** Such a rule loads, and matches
something else:

| Expression | In PCRE2 | Without it | Write |
|---|---|---|---|
| `\h` | a space or a tab | a hexadecimal digit | `[ \t]` |
| `\H` | not a space or a tab | not a hexadecimal digit | `[^ \t]` |
| `\v` | any line break character | the byte `\x0b` only | `[\n\x0b\f\r]` |
| `\R` | a line break, `\x85` too | a line break, not `\x85` | `(?:\r\n\|[\n\x0b\f\r\x85])` |
| `\Z` | the end, or before one last line break | before several of them too | `(?=\n?\z)` |
| `(?R)` | the whole expression again | a flag | `\g<0>` |
| `[[:<:]]`, `[[:>:]]` | the start, the end of a word | the characters `:`, `<`, `>` | `\b` |
| `a{,2}` | that text (before PCRE2 10.43) | up to two `a` | `a\{,2}` |
| `[a-z--]` | `--` is a `-` | what is before it, less what is after it | `[a-z\-]` |

**Refused.** The rules do not load, and the error says why: `(?|...)`,
`(?&name)`, `(*COMMIT)` and the other verbs, `(*UTF)`, `\cA`, `\012`, `\X`,
`\p{...}`.

**While matching.**

- `^` also matches after a line break that ends the value.
- `SecPcreMatchLimit` is not used. Most expressions are searched without
  backtracking, in a time that grows with the length of the value. One with
  a lookaround, a backreference, or a possessive or atomic group does
  backtrack, and fails after 10 million steps as with PCRE2's own limit
  (`MSC_PCRE_LIMITS_EXCEEDED`).
- `SecPcreTimeLimit` is looked at between two searches: one that runs is
  not stopped.
- `@rxGlobal` can give fewer empty matches.

## WebAssembly

Without its optional features the engine has no C in it, and builds for
WebAssembly:

```sh
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1 -p modsecurity --lib --no-default-features
```

It loads and runs OWASP CRS there. The runtime gives it what WASI has: a
clock, random numbers, and files only where it allows them. Where there
are none, `RulesBuilder::add_file` gives the engine its rule files, and the
lists they name, from memory. What such a
build does not have:

- `@rbl` (no DNS): a rule with it does not load;
- `@inspectFile` with a program: every value is a match, as when the
  program cannot be run;
- the features left out: XML, Lua, `@geoLookup`, `@fuzzyHash`, HTTPS, and
  collections shared between processes (each instance has its own, in
  memory);
- PCRE2: see [above](#regular-expressions-without-pcre2);
- permissions of files, locks on them, and log rotation.

## From Rust

```rust
use modsecurity::inspection::Inspection;
use modsecurity::{ModSecurity, RulesBuilder};

let engine = ModSecurity::new();
let mut rules = RulesBuilder::new();
rules.load_file("modsecurity.conf".as_ref()).ok();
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
[examples/axum](../examples/axum).

## Testing

```sh
cargo test
```

runs the unit tests and the original ModSecurity regression and unit
suites. `test/crs/run.sh` runs the OWASP CRS regression suite through
nginx, and `test/differential/run.sh` compares the outputs with the C++
library's on CRS traffic. [CLAUDE.md](../CLAUDE.md) has the full checklist
for a change.
