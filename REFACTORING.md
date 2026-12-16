This phase separates the Rust design from the original C++ class layout.
The compatibility target is the existing engine's inputs, configuration,
diagnostics, persistence format and C API. It does not reinterpret legacy
quirks as bugs to fix during a refactor.

The first pass identified these concrete changes, in implementation order:

| Component | Previous representation | Rust representation and benefit |
|---|---|---|
| Collection records | `has_value`, `has_expiry_time`, an always-present byte vector and an optional timestamp; an in-place decoder with `invalid`/`done` flags | Independent `Option` fields distinguish absent and empty values. A pure decoder uses slices and early returns, eliminating stale state and duplicated presence flags. |
| LMDB traversal | Manual cursor close and a raw-value helper with an unconstrained output lifetime | A cursor guard borrows its transaction and closes on drop, including unwinding. Returned slices borrow the cursor until its next step. Raw-value conversion also borrows the transaction. Only the two supported forward traversal operations are expressible. |
| `setvar` | An operation tag plus a separate optional predicate, allowing missing or irrelevant operands | `Set`, `Add` and `Subtract` own their operands; `SetToOne` and `Unset` carry none. The parser constructs valid operations directly. |
| Phase storage | A `Rules` class wrapping a public vector, with `insert`, `size` and `at` forwarding methods | Phase storage owns vectors and exposes slices. Duplicate checking, ordered merging and dumping stay together in `rules_set_phases.rs`; the redundant `rules.rs` module is removed. |
| Runtime strings | A publicly mutable macro flag alongside a vector of literal/variable holders | A private literal/interpolated enum determines macro presence. Adjacent literal fragments are joined while building the string, so plain text can be borrowed during evaluation. |
| Transaction collections | A boxed concrete `TX` collection despite exclusive ownership by its transaction | The transaction owns the collection directly, avoiding an allocation without changing collection behavior or synchronization. |

The C entry points and ABI are unchanged. The normal Rust embedding API
(`ModSecurity`, `RulesSet`, `Transaction`) remains the same. Low-level Rust
construction/access APIs for collection records, `SetVar` and phase storage
change with their representations; repository callers are updated together.
No dependencies or blanket lint suppressions were added.

Compatibility details covered by focused tests include:

- Persistence retains unescaped arbitrary bytes, field order, exact ten-digit
  expiry decoding, zero-expiry quirks, pre-epoch serialization and whole-input
  fallback on malformed records. Empty values differ from absent values.
- Expiry uses the same inclusive boundary and signed-second arithmetic,
  including `i32::MIN`. Updating a value retains its expiry.
- Collection iteration, duplicate resolution and deletion order remain intact.
  LMDB's single-match traversal still starts at the first database entry,
  rather than seeking to the requested key.
- `setvar` keeps prefix integer parsing, invalid/out-of-range operands as zero,
  wrapping arithmetic, operand/name expansion order and existing log text.
- Merges check a whole phase before appending it. On duplicates, earlier
  phases remain appended; later phases do not. Only operator-rule IDs are
  checked, and rules remain shared with the source set.
- Macro expansion retains arbitrary bytes, first-value selection, missing
  values and the restriction that only operator rules reach `RULE` macros.

Baseline checks passed with default and minimal features. Default library
tests initially had 179 passes and two ignored diagnostic helpers. The suite
wrapper deliberately accepts the same 11 upstream `phpArgsNames` failures;
these are not newly introduced failures. Formatting and strict Clippy also
passed before changes.

Verification includes default/minimal tests, tests with both opt-in matcher
features, strict Clippy, and the normally ignored parser-error suite run in
isolation. A temporary differential decoder harness compared 1,901,526
generated inputs against the original decoder, including all single-byte
substitutions of representative records; value presence, expiry presence,
values and serialized bytes matched. The existing C-API differential harness
also compared the saved pre-refactor release library with the refactored
library: all 60 CRS requests matched with debug logging on and off, and all
582,671 debug-log lines matched byte-for-byte. This checks the refactor
against its Rust baseline, not a newly built C++ reference.

Performance was measured against the release library from commit `562e655`,
using `test/benchmark/bench_capi.c`, the existing CRS configuration/corpus,
Rust 1.98.1 on aarch64, and CPU 3 affinity. Five repetitions alternated the
old and new libraries (reversing which ran first on alternate repetitions).
The scenarios used 10,000 upstream transactions, 50 PL1 corpus iterations
and 30 PL4 corpus iterations per run. Median transactions per second:

| Scenario | Before | After | Change |
|---|---:|---:|---:|
| Upstream request | 3,933.7 | 3,831.7 | -2.6% |
| CRS corpus, PL1 | 3,298.7 | 3,518.9 | +6.7% |
| CRS corpus, PL4 | 2,143.9 | 2,129.0 | -0.7% |

These short, noisy runs show no large regression; they do not establish a
general speedup or measure persistent-collection-heavy workloads.

Checks used (at the time; the `pm-aho-corasick` and `ipmatch-prefix-trie`
features were removed later):

```sh
cargo build --release --lib
cargo test
cargo test --no-default-features
cargo test --features pm-aho-corasick,ipmatch-prefix-trie
cargo test --lib regression_parser_errors -- --ignored
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --all-targets -- -D warnings
cargo clippy --all-targets --features pm-aho-corasick,ipmatch-prefix-trie -- -D warnings
```

Some C++-derived patterns are retained deliberately:

- `Arc<Rule>` supports sharing across merged rule sets; `VariableValue` uses
  copy-on-write sharing to avoid repeatedly copying request data during rule
  evaluation. Boxed macro variables keep literal fragments small.
- Action/operator traits and collection/debug-log interfaces support runtime
  selection and extension. Converting all of them to large enums would not
  provide a demonstrated benefit.
- The compatibility multimap reproduces observable iteration order. Native
  `HashMap` iteration is not a substitute. The default ACMP/IP-tree algorithms
  keep their documented quirks; their opt-in alternatives remain opt-in.
- The shared-file registry and audit-writer lifecycle retain their by-name
  reopen/failure semantics. (Since replaced by owned handles, see "Owned
  state instead of process globals".)
- Remaining unsafe code is concentrated in the C ABI, external libraries and
  platform compatibility functions. The touched LMDB operations document
  handle validity, ownership and lifetime requirements. PCRE2 flags/errors,
  C allocation conventions, numeric formatting and platform parsing were not
  replaced with superficially similar APIs.

The nginx workspace member requires a separately configured nginx source/build
tree and is excluded from the default Cargo checks. This phase does not change
connector code. The CRS comparison and performance checks exercise the library
through its C API, rather than through a running nginx deployment.

The second pass starts from `7d3d2c4` and changes collection ownership across
actions, operators, variable resolution and Lua callbacks. Its baseline had
190 passing library tests and the same two ignored diagnostic helpers; the
full default suites, strict Clippy and release build passed before changes.

| Inspected issue | Change and practical benefit |
|---|---|
| TX reused a shared persistent backend, including an `RwLock`, expiry records and write-through-`&self` methods | `TransactionVariables` is owned by its transaction. Reads return borrowed byte slices; writes require `&mut` and accept owned buffers. `setvar` and Lua transfer their computed values without another copy. SecLang already rejects TX expiry, so the native TX type does not carry expiry machinery. |
| Five backend pointers and five independent selected keys were paired manually in several callers | `CollectionBinding` pairs a private backend reference with its transaction's selected key. The `Persistent` enum belongs to the collection domain and selects a binding. The binding owns compartment construction; the backend trait no longer duplicates every operation with a `_c` compartment overload. |
| Dynamic variable name, store and delete hooks independently repeated inheritance-style type checks | `Variable::write_target` returns one explicit target carrying its name expression and destination. Ordinary targets cannot perform writes. Persistent deletion retains the SESSION/IP-compartment exception in one place. |
| Lua downgraded the mutable transaction to a shared reference and relied on the backend's interior mutability for writes | Scoped callbacks use a temporary `RefCell<&mut Transaction>`. Native reads/writes borrow only for their duration; Lua allocations, conversions and calls run without a transaction borrow. This keeps foreign callback coordination at the boundary, while native engine code uses ordinary ownership. |
| Collection-selection actions copied an expanded key and kept string tags to rediscover the collection later | `initcol` stores its validated enum. Selection actions move the expanded key into the binding after updating the anchored variables that also need it. |

The normal embedding entry points and C ABI remain unchanged. The low-level
Rust collection API deliberately changes: `t.collections.tx` provides
`get`, `set` and `remove`; persistent selections use fields such as
`t.collections.ip.key` and binding methods. The old TX backend/expiry methods,
dynamic write hooks and `_c` trait overloads are removed rather than retained
as a second mutation interface. All repository callers are updated.

The compatibility container remains in TX because its ordering is observable.
A regression test compares the new TX implementation against the previous
in-memory backend through more than 1,400 keys, rehashing, case aliases,
binary keys, updates, deletions, exclusions and regex selection. Another
checks empty values, empty keys and original key spelling. Existing tests
continue to cover collection compartments, case rules, expiry rejection,
SESSION deletion and arithmetic/macro behavior. A Lua regression test forces
garbage-collection finalizers to re-enter `m.getvar` and `m.setvar` while
another callback produces Lua values, then verifies subsequent access after
a caught Lua argument error.

The default library suite now has 193 passing tests. Default, minimal-feature
and opt-in matcher test suites and strict Clippy checks pass, along with
formatting and the release build. The known 11 upstream unit-suite failures
remain exactly as before. Comparing the saved `7d3d2c4` release library with
this pass through the C API gives identical output for all 60 CRS requests
with debug logging enabled and disabled; all 582,671 debug-log lines match
byte-for-byte.

Release benchmarks compare this pass with the saved `7d3d2c4` library using
the same C API harness and rule files. Five runs per workload alternate the
before/after order and pin execution to CPU 3. Median throughput was:

| Workload | Before (transactions/s) | After (transactions/s) | Change |
|---|---:|---:|---:|
| Upstream request, PL1 | 4,137.1 | 4,239.9 | +2.48% |
| 60-request corpus, PL1 | 3,573.8 | 3,660.3 | +2.42% |
| 60-request corpus, PL4 | 2,226.4 | 2,272.1 | +2.05% |

Each run processes 10,000 upstream requests, 3,000 PL1 corpus requests or
1,800 PL4 corpus requests. These local measurements show no material
throughput regression in the exercised paths; they are not a guarantee for
other deployments or workloads.

This pass does not redesign the main transaction pipeline, the complete
action-construction hierarchy or shared-file/audit-writer lifecycles. Shared
persistent backends retain synchronization, and existing external-library
unsafe boundaries remain. The new TX store and binding code use no unsafe
code or interior mutability; the scoped Lua borrow cell is the deliberate
exception at the callback boundary.

The third pass starts from `7f9a09b` and narrows ownership in request argument
and JSON parsing. Its default baseline had 193 passing library tests and two
ignored diagnostic helpers; full tests and strict Clippy passed before edits.

| Inspected issue | Change and practical benefit |
|---|---|
| JSON retained a yajl-style `process_chunk`/`complete` interface, copying the already buffered request into another buffer | `Json::parse` borrows the body and calls an argument sink directly. There is no second input buffer or intermediate list of parsed arguments. Cancellation still stops at the same scalar and preserves earlier arguments. |
| JSON callbacks borrowed the entire transaction; the transaction temporarily removed an `Option<Box<Json>>` to call them | `ArgumentWriter` borrows variable state plus logging/configuration context. The transaction can independently borrow its body and plain owned `Json` state. There is no temporary missing parser or allocation for the parser object. |
| JSON stored both a container stack and a signed depth counter, comparing depth against a floating-point limit | The stack length is the depth, and the configured limit remains an integer. The existing sticky depth-error flag and partial path state are retained across repeated processing. |
| Form parsing first copied every input segment into an owned vector, then copied keys and values for decoding | A borrowed `split_inclusive` traversal retains `std::getline` empty/trailing-separator semantics. Only the key and value being decoded need owned buffers. |
| Request/response variable population cloned whole bodies before copying them into anchored variables | Independent field borrows remove those temporary copies. The body snapshots required by rule variables are still owned. XML and multipart retain their existing parser paths and their temporary input copy. |

`Transaction::add_argument` and `extract_arguments` retain their existing
signatures and return behavior. The low-level `Transaction::json` field is now
a `Json` value, and its parser uses the borrowed-input API. Normal embedding
entry points and the C ABI are unchanged. No dependencies or unsafe code were
added.

Four regression tests cover repeated JSON processing after errors, empty-body
error handling, sticky depth errors, binary argument values, decoded-key
offsets, custom separators, empty arguments, origin case sensitivity and
continued form decoding after an argument limit. The repeated-processing
tests were also run against the original implementation before refactoring.
Error text, `ARGS_COMBINED_SIZE` floating-point formatting, insertion order
and debug logging are deliberately preserved.

Default, minimal-feature and opt-in matcher suites pass, with 197, 181 and
198 library tests respectively (two diagnostic helpers remain ignored in each).
Strict Clippy passes for all three configurations. The known 11 upstream
unit-suite failures remain unchanged. The release C API comparison matches
all 60 CRS requests with logging enabled and disabled and all 582,671 debug
lines byte-for-byte.

A separate C API comparison exercises 27 JSON/form requests under seven
configurations: normal parsing, an argument limit, depth limits of zero and
two, a body-size limit, disabled body access and a custom separator. All 189
request outputs and 12,718 debug lines match the saved baseline byte-for-byte,
including malformed input, duplicate/empty keys, raw numeric spelling and
invalid UTF-8.

Five alternating, CPU-3-pinned release benchmark runs compare this pass with
`7f9a09b`. The three CRS workloads use the same harness and iteration counts
as the previous pass. Two additional workloads process 500 requests per run,
each with a single 512 KiB value in a JSON object or URL-encoded form. Those
use body access enabled, 1 MiB body limits and one JSON-selection rule, without
CRS or debug logging, to exercise parsing and copying directly.

| Workload | Before (transactions/s) | After (transactions/s) | Change |
|---|---:|---:|---:|
| Upstream request, PL1 | 4,135.9 | 4,246.6 | +2.68% |
| 60-request corpus, PL1 | 3,672.0 | 3,681.3 | +0.25% |
| 60-request corpus, PL4 | 2,270.1 | 2,286.2 | +0.71% |
| 512 KiB JSON value | 619.2 | 632.9 | +2.21% |
| 512 KiB form value | 1,044.2 | 1,116.4 | +6.91% |

These local median throughput measurements show no material regression in
the exercised paths. Formatting, whitespace checks and the release build
also pass. The broader phase orchestrator, XML/multipart parser ownership,
action construction and shared-file/logging lifecycles remain unchanged;
this pass introduces no new unsafe code or suppression attributes.

The content-offset renderer also no longer carries private emulations of
`std::stoi` and `std::string::substr`. Its offset tokens come from decimal
regex captures, so standard `parse::<i32>()` supplies the required range
checking without a general prefix parser. Checked offsets and borrowed byte
slices replace substring allocation. The public renderer retains its error
text and error precedence, end-of-content truncation, NUL termination and
existing output quirks. Two regression tests covering integer boundaries,
leading zeros, empty ranges and binary content passed before and after the
change. Full default tests (199 library tests), strict Clippy and formatting
pass; the known upstream failures and ignored diagnostics are unchanged.

## SecLang front end: a `pest` grammar

The SecLang parser was a port of the C++ flex scanner and bison parser: a
table-driven LALR(1) automaton (`seclang_parser.rs`, ~3,500 lines) and a
flex engine with 35 start conditions (`seclang_scanner.rs`, ~2,000 lines).
It was hard to change and carried scanner bugs (e.g. upstream PR 3753). It
is replaced by:

- `src/parser/seclang.pest`: the grammar of directives, variables, operators
  and actions (~230 lines).
- `src/parser/syntax.rs`: reads one statement at a time into a small syntax
  tree that borrows the configuration text.
- `crates/modsecurity/src/parser/build.rs`: applies each statement (names, values, rules,
  `Include`) through the same constructors as before. Directive values are
  read as the C++ scanner reads them (first separator, `parserSanitizer`,
  longest match between its rules), so properties and rules are the same.

The replacement was first added behind a `pest-parser` feature (commit
4a83876), compared with the old parser as below, and then made the only
parser (the owner accepted the load-time cost). The comparison harness was
removed with the old parser; `crates/modsecurity/src/parser/tests.rs` keeps the configuration
corpus and checks that both ways of reading a file build the same.

Compatibility:

- What a configuration builds is identical on real configurations, compared
  by `src/parser/equivalence.rs` (rules of every phase, all properties,
  default actions, exceptions): OWASP CRS 4.8 (each file and the whole set
  through `Include`), `modsecurity.conf-recommended`, the rules of every
  regression test, the downloaded regression rule file and the `.conf` files
  of `test/test-cases/data` — 831 configurations.
- C++ quirks kept by this change (fixed afterwards, each in its own commit;
  see `MIGRATION.md`):
  rule line numbers as the C++ scanner counts them (fixed since: they are
  the line of the rule's keyword);
  a `%` right after a macro is dropped (kept on purpose: `%{VAR}%` is a
  form the regression tests use; a lone `%` elsewhere was fixed since); the escaped quote of PR 3753 keeps
  its backslash (fixed since for operators); an action list may miss its closing quote at the end of a
  line (kept: made an error for a while, then restored, since configurations
  rely on it: four upstream regression test files, and the CRS google-oauth2
  plugin 1.0.0); a directive on the line right after a rule without actions is an
  error (fixed since); a whole collection followed by a plain regular expression
  (`SecRule TX "foo"`) is an error (fixed since); an unknown `@operator` is a regular
  expression (fixed since); `phase:'request'` builds an `allow` action (fixed since).
- Syntax error messages and their line/column differ (approved: not part of
  the contract). The regression runner compares only that a syntax error
  happens, and the other errors without their position.
- The whole regression suite passes; the differential
  test against C++ (60 requests, CRS PL4, 582,671 debug log lines, and the
  pass without the debug log) is identical; the CRS suite through nginx
  passes (3,876/3,876).
- A file is read at once; after a syntax error it is read again statement
  by statement, so the statements before the error are applied first (as
  in C++). Both reads build the same on every real configuration (tested).
- Performance (7 interleaved runs against the flex parser, CRS with
  `modsecurity.conf-recommended`): transactions/s, p99 and RSS unchanged
  (PL1 3,560 → 3,555 tx/s median, PL4 2,199 → 2,214; RSS −1 MB); rule load
  time PL1 43.9 → 48.1 ms best (44.4 → 51.7 median), PL4 44.1 → 48.4 best
  (44.3 → 49.2 median), i.e. about +4 to +7 ms per CRS load. The text
  classes are written so that pest skips plain runs with `memchr`
  (`(!"x" ~ ANY)*` inside atomic rules), pest is built without its stack
  guard, and ASCII configurations are parsed without copying.
- On 1,004,685 single-character mutations of 1,000 configuration lines,
  the new parser never accepts what the old one rejects. 10,169 mutations
  are rejected by the new parser only: junk at token boundaries that the
  flex scanner silently skips (its default rule echoes unmatched bytes to
  stdout; that output is gone) or misreads, e.g. `SecRule% ARGS`, `"@lt 3""`, `"@lt' 3"`,
  `!"@rx a"`. 4 build differently: `setvar:tx.a=\%{x}`, where flex makes
  `=\%{x}` part of the key.

## Unsafe code only at the boundaries

`unsafe` is confined to the modules where Rust meets C, and the compiler
enforces it: the crate has `#![deny(unsafe_code)]`, and only these modules
allow it (where they are declared):

| Module | Boundary |
|---|---|
| `capi` | the C API (`msc_*`, `ModSecurityIntervention`); since moved to the `modsecurity-capi` crate |
| `utils::regex` | PCRE2 |
| `utils::libxml2` | libxml2 |
| `utils::system` | libc (`wordexp`, `mkstemp`, `setenv`, time, `strerror`) |
| `utils::geo_lookup` | MaxMind DB |
| `utils::https_client` | curl |
| `collection::backend::lmdb` | LMDB |
| `engine::lua` | Lua |
| `operators::fuzzy_hash` | ssdeep |

(plus three tests that compare with C functions).
These modules have since become the `modsecurity-capi` and
`modsecurity-native` crates (see "Workspace" below).

Steps:
- The C API moved from `c_api` submodules of `transaction.rs`,
  `rules_set.rs` and `modsecurity.rs`, and the C half of `intervention.rs`,
  to `src/capi/`. The exported symbols are unchanged (39 `msc_*`, compared
  with `nm`).
- `@verifyCC` used a private PCRE2 binding: it uses `utils::regex`
  (`Regex::find_at`). `id:` validation used `snprintf("%.40g")`: `format_g`
  does it in safe Rust (compared with `snprintf` on 60,000 doubles).
  `setenv` and `mkstemp` moved to `utils::system`.
- libxml2: the FFI moved from the request body processor to
  `utils::libxml2`, with a safe API (`PushParser`, `SaxParser` +
  `SaxHandler`, `Document::{xpath, validate_dtd, validate_schema}`, `Dtd`)
  that the body processor, the `XML` variable and the validation operators
  use.

No behavior change (regression and unit suites, differential test, CRS);
`Transaction` stays `Send`, `ModSecurity` and `RulesSet` `Send + Sync`
(tested).

## Owned state instead of process globals

C++ keeps some configuration state in process-wide singletons. The Rust
code gives it to the object it belongs to.

- **Log files.** The debug log and the audit log writers opened files
  through a registry by name, and closed them by name: a writer released
  whatever its configuration named at the time it was dropped, which after
  a merge was the new configuration's files (fixed first, see MIGRATION.md).
  `SharedFile::open` now returns an `Arc<SharedFile>` that the log keeps
  (`DefaultDebugLog::file`, the audit `Writer` enum); the file is closed with
  its last handle. The registry remains, with weak entries, so that the logs
  of one process that name the same path still share one descriptor and one
  mutex (the `fcntl` lock does not exclude threads). No behavior change.
- **GeoIP database.** `GeoLookup::instance()` was replaced by `GeoDb`, owned
  by the rule set (`RulesSetProperties::geo_db`, an `Arc` shared by the rule
  sets it is merged into). The C API creates rule sets without a
  `ModSecurity`, so the rule set, not the engine, is the owner. This changes
  which database a rule set without `SecGeoLookupDb` uses (MIGRATION.md). The
  database is read into memory, as before; one per `SecGeoLookupDb` loaded,
  where C++ replaced (and leaked) a memory map. Memory-mapping it would need
  `maxminddb`'s `mmap` feature.
- **`msc_who_am_i`** returned a string cached in a process-wide static (the
  first instance's). Each `ModSecurity` now keeps its own C string, which
  lives as long as the instance, as the C++ API documents. Same text.

Kept as process state, on purpose:
- The LMDB environment of the persistent collections: LMDB forbids opening
  one environment twice in a process, and its path is fixed
  (`./modsec-shared-collections`).
- The `SharedFile` registry (weak entries, see above), the per-machine
  `UNIQUE_ID`, and the per-thread PCRE2 match scratch and libinjection test
  hooks, which are caches or test aids rather than configuration.

## Documentation describes the Rust code

The module headers no longer start with "Port of `file.cc`" (161 files),
and doc comments that only named the C++ counterpart (`` /// `resolveFirst` ``,
`` /// `luhnVerify`: ... ``) now say what the item does (about 400). Names
that mean something to users stay: SecLang directives, actions, operators
and variables, `msc_*`, and library functions (`luaL_checkstring`,
`getaddrinfo`); so do the notes on how the code relates to C++ behavior
(quirks kept, "as in C++"), since C++ remains the behavioral reference.
Comments only: checked by comparing the code with comments stripped, and
`cargo doc` gives the same warnings as before (all new links resolve).

## A small public Rust API

The crate exposed nearly every module (`actions`, `operators`, `variables`,
`utils`, ...) and the internals of its main types (133 public fields on
`Transaction`). The API is now the types re-exported at the crate root:

- `ModSecurity`, `RulesSet`, `Transaction`, `Intervention`;
- the server log callback: `ModSecLogCb`, `ServerLogEntry`, `RuleMessage`
  (with the `LogProperties` and `LogParts` flag sets);
- the `DebugLog` trait, for `RulesSet::with_debug_log`;
- the version constants, and `ModSecurity::process_content_offset`;
- `LoadError`, the error of `RulesSet::load*` and `RulesSet::merge`
  (a `std::error::Error` holding the parser errors the C API reports).

Everything else is `pub(crate)`: the modules, the fields of the API types
and their engine-internal methods (rule evaluation, merging a parser
driver, audit log rendering, ...). The C API (`capi`) is unchanged: same
39 exported `msc_*` symbols. The test utilities of the repository reach the
internals they drive (operators, transformations, the JSON tree parser) via
`modsecurity::internal`, which is `#[doc(hidden)]` and not an API.

Making the modules private surfaced code nothing used, removed:
`Collection::{name, update_first, resolve_single_match}` (and the LMDB
`MDB_NEXT_DUP` walk the last one needed), the regex resolution helpers
of the anchored variables, unused constants (`ACMP_FLAG_*`, `OVECCOUNT`,
`IPV4_LEN`, ...), and a few unused wrappers. Helpers only the unit tests
used are `#[cfg(test)]`; code only an optional feature uses (Lua, LMDB,
libxml2, curl) or that an opt-in feature replaces (ACMP, the crit-bit IP
tree) says so where it is declared.

## Embedding in Rust HTTP servers

Two opt-in features build on the API above, without changing the default
build:

- `http`: `Transaction::process_request_head` and `process_response_head`
  take `http::Request`/`http::Response` (the request target, method,
  version and headers, then the phase), and `Intervention::to_response`
  builds the response the nginx connector would send (a redirect to the
  URL, or an empty response with the status). For HTTP/2 and 3 the target
  is the path and query, with a `Host` header from the authority, as
  nginx passes them. `Transaction::process_connection_addrs` (always
  available) takes `SocketAddr`s.
- `tower`: `middleware::ModSecurityLayer`, a tower `Layer` that runs the
  phases in the nginx connector's order around an inner service. The
  request body is read completely and handed on in the caller's body type
  (any body that converts from `Bytes`); the response body is buffered
  only when the rules inspect it. Errors are the inner service's (body
  read failures become 400/502 responses), so it fits axum, which needs
  infallible services.

`examples/axum` (a workspace member outside `default-members`) serves an
application behind the layer and tests it over real sockets.

## Workspace: engine, native wrappers, C API

The single crate is split along its two boundaries with C (approved by
the owner):

| Crate | Path | Contents |
|---|---|---|
| `modsecurity` | `.` | the engine and its Rust API (rlib); `#![forbid(unsafe_code)]` |
| `modsecurity-native` | `crates/modsecurity-native` | the C libraries behind safe APIs: PCRE2, libxml2, LMDB, ssdeep, Lua, libc calls |
| `modsecurity-transformations` | `crates/modsecurity-transformations` | the `t:` transformations as pure functions, and the decoders shared with the engine |
| `modsecurity-seclang` | `crates/modsecurity-seclang` | the SecLang grammar (`seclang.pest`) and its syntax tree |
| `modsecurity-compat` | `crates/modsecurity-compat` | what reproduces C++ behavior: ACMP, the crit-bit IP tree, the libstdc++-ordered multimap, the yajl-compatible JSON |
| `modsecurity-operators` | `crates/modsecurity-operators` | the 33 operators that only match, against the `Context` and `Resources` traits |
| `modsecurity-body` | `crates/modsecurity-body` | the request body processors (multipart, JSON, XML), against context traits |
| `modsecurity-capi` | `crates/modsecurity-capi` | the `msc_*` C API: `libmodsecurity.so.3` and `libmodsecurity.a` |
| `modsecurity-openapi` | `crates/modsecurity-openapi` | validation of requests against an OpenAPI 3.0/3.1 document; standalone (see below) |

The engine stays at the root, so the test suites, the test data and the
scripts keep their paths. The C library is built with `cargo build -p
modsecurity-capi` (part of the default members); its library target is
still named `modsecurity`, so the files keep their names, and its
features forward to the engine's. The exported symbols, the SONAME and
the linked libraries are identical to the single crate's (compared with
`nm -D` and `readelf -d`). The C API uses only the engine's public API;
it needed two accessors, `Transaction::rule_messages` and
`RuleMessage::rule_id` (for `msc_get_rules_messages_*`), and
`ModSecurity::who_am_i_c` became public.

`modsecurity-native` holds all the engine's `unsafe` code, so the engine
crate forbids it (`forbid`, which no module can lift):

- moved as they were: the PCRE2 wrapper (`regex`) and the libxml2 one
  (`libxml2`); the engine re-exports them as `utils::regex` and
  `utils::libxml2`;
- `posix`: `setenv`, `mkstemp`, `wordexp` and `gai_strerror`, taken out
  of `utils::system` and the GeoIP lookup;
- `lmdb`: the shared environment, transactions (`get`/`put`/`del`/
  `commit`, aborted on drop) and cursors, with borrows that tie returned
  values to their transaction; the collection backend uses them;
- `ssdeep` (`hash`, `compare`) and `lua::new_state` (the one `unsafe`
  `mlua` constructor);
- `testing` (a feature, enabled by the engine's dev-dependency): the C
  functions tests compare with (`inet_pton`, `snprintf`, `strftime`,
  `strerror`).

The native crate links libxml2 and libfuzzy (its build script); the
engine's features enable its features. The C library's symbols, SONAME
and NEEDED entries are again identical. The library benchmark,
interleaved against the parent commit (5 rounds, and 10 for `upstream`),
shows no difference beyond noise (best throughput `upstream` 4182 → 4175
tx/s, `corpus_pl1` 3613 → 3569, `corpus_pl4` 2252 → 2249; medians
+3.3%, +2.7%, +1.1%), so the PCRE2 calls crossing a crate boundary cost
nothing measurable.

### The transformations crate

`modsecurity-transformations` holds the 38 transformations as functions on
bytes: `Transformation` (an enum) with `apply(value, &Context)`. Nothing in
it knows rules or transactions; the one outside input, the unicode map of
`t:urlDecodeUni`, comes in the `Context`. The engine's action
(`actions::transformation::Transformation`: the name as written plus the
kind) builds the context from the transaction.

- The two name lookups live together: `from_name` (what a rule writes
  after `t:`, any case; the parser's table, which moved here) and
  `from_name_prefix` (the C++ factory's case-sensitive prefix match, still
  used by Lua and `process_content_offset`). They differ on purpose
  (`cmdLine` vs `cmd_line`, prefixes, unknown names), so they stay two.
- The decoders the engine uses elsewhere moved with them and are
  re-exported under their old paths: `base64`, `url` (`utils::decode`) and
  the byte helpers `chars` (part of `utils::string`).
- `[profile.release] lto = "thin"`: without it the split measured 1-2% of
  throughput (calls into the crate are not inlined); with it the build is
  at parity or ahead, and rule loading is about 6% faster. A from-scratch
  release build of the C library takes about 20 s either way.

### The SecLang syntax crate

`modsecurity-seclang` is the grammar and the syntax tree (`Statement`,
`Directive`, ...) that used to be `parser::syntax`; it depends only on
`pest`. It knows the shape of the language, not its names: the engine's
`parser::build` still decides which variables, operators and actions exist,
so the crate also suits tools that only read configurations. The engine
refers to it as `parser::syntax`.

### The compat crate, and whole-program optimization

`modsecurity-compat` holds the four modules that exist to reproduce what
the C++ library does, quirks included, and that depend on nothing else:
`acmp` (`@pm`), `msc_tree` (`@ipMatch` and its address parsing),
`unordered_multimap` (the iteration order of `ARGS` & co.) and `json`
(yajl's reader and writer). The engine re-exports them under `utils::`.
The `ipmatch-prefix-trie` feature forwards to the crate, which now owns the
`prefix-trie` and `ipnet` dependencies.

The release profile is now `lto = "fat"` with `codegen-units = 1`. Thin
LTO left this split about 1% slower (an A/A control put the noise floor at
0.5%); whole-program optimization makes crate boundaries free and is about
2% faster than before any split. A release build takes about 30 s.

## Operators see a `MatchContext`, not the transaction

`Operator::evaluate` took the transaction, the rule and the rule message.
It now takes a `MatchContext` and the input. The context offers what a
matcher needs and nothing else: the parameter expanded for the
transaction, whether the rule captures, `set_capture`, `matched`,
`offset`, the PCRE match limit and error reports, and the debug log
(`op_dbg!`). 33 of the 38 operators use only that. The five that are part
of the engine rather than matchers (`@geoLookup`, `@inspectFile`, `@rbl`,
`@validateDTD`, `@validateSchema`) reach the transaction through
`MatchContext::transaction`, which marks them. This is the step before
moving the matchers to their own crate: the context becomes that crate's
trait.

### The operators crate

`modsecurity-operators` holds the 33 operators that only match. Its
`Context` trait is what `MatchContext` offered (the engine implements it
for `MatchContext`), and `Operator::init` gets a `Resources` for the files
and URLs a parameter names (`@pmFromFile`, `@ipMatchFromFile`,
`@fuzzyHash`); the engine supplies its resource lookup and HTTPS client.
An operator's `Param` is plain data (the text without macros, and whether
it has any); the engine's `RuleOperator` keeps the macro string and the
context expands it.

The engine keeps its own `Operator` trait, which takes the `MatchContext`:
the five operators that need the transaction implement it directly
(`@geoLookup`, `@inspectFile`, `@rbl`, `@validateDTD`, `@validateSchema`),
and a `Matcher` wrapper runs the crate's operators behind it. The crate's
tests run against a recording context, without a transaction. The byte and
string helpers both sides use (`find`, `limit_to`, `to_hex_if_needed`,
`split`, the hex digits) are in `modsecurity_compat::chars`.

### The body processors crate

`modsecurity-body` holds the three request body processors. Each reports
what it parses through a trait the transaction implements
(`transaction/body.rs`):

- `multipart::Context`: `set` / `add` for the 27 variables the parser
  reports (named by the `Flag` and `Entries` enums), the upload settings
  (`Uploads`), the name prefix of a temporary upload file, `keep_tmp_file`
  and the debug log;
- `xml::Context`: the two XML settings, `add_argument` and the debug log;
- `json`: it already took a callback for the arguments.

Their tests that run a whole transaction stayed in the engine
(`request_body_processor/tests/`). `chomp`, `lossy` and `strerror`
(`compat::errno`) moved to `modsecurity-compat`.


## `Transaction` state grouped by purpose

The 41 loose fields of `Transaction` are now five structs, one per
concern (the first step of splitting the transaction, see `PLAN.md`):

| Field | Type | Holds |
|---|---|---|
| `http` | `HttpData` | the exchange as the connector reported it: addresses and ports, host name, HTTP version, the raw and decoded URIs, the request and response bodies, `ARGS_COMBINED_SIZE`, the status code |
| `body` | `BodyProcessing` | the body type and the processor chosen, the XML and JSON processors, the multipart temporary files |
| `ctl` | `CtlOverrides` | what `ctl:` changed for this transaction: rule engine, body access, XML into `ARGS`, audit engine and parts, the five `ruleRemove*` lists |
| `eval` | `EvalState<'a>` | `skip_next`, the `SecMarker` being skipped to, `allow`, the chain being evaluated, captures, the reused buffers |
| `outcome` | `Outcome<'a>` | the rule messages, the intervention, `is_interrupted`, the highest severity |

`ms`, `rules`, `id`, the two timestamps, `vars`, `collections`,
`variable_envs` and `log_cb_data` stay on `Transaction`. `PLAN.md` put
the audit-log `ctl` settings with logging; they are in `ctl` because
`ctl:` sets them like the others. Field names are unchanged except where
the group repeats them: `eval_scratch` → `eval.scratch`,
`sec_rule_engine` → `ctl.rule_engine`, `sec_xml_parse_xml_into_args` →
`ctl.parse_xml_into_args`, `ctl_audit_engine` → `ctl.audit_engine`.

The accesses were rewritten from the compiler's errors (a script turned
each "no field `x` on type `Transaction`" into `x`'s new path), so no
statement changed place. Drop order changed only among fields whose drop
has no visible effect: the temporary files are still released, with
their debug messages, by `Transaction::drop` before any field is
dropped. The differential test is identical (582,671 debug log lines;
outputs with and without the debug log), and the C library's symbols,
SONAME and NEEDED are unchanged.

## Actions see an `ActionContext`, not the transaction

`Action::evaluate` takes one `&mut ActionContext` instead of the rule, the
transaction and the rule message (`crates/modsecurity/src/actions/context.rs`; the second
step of splitting the transaction, see `PLAN.md`). The context offers what
actions do, as typed operations:

| Operations | Used by |
|---|---|
| `debug_enabled`, `debug` (the `act_dbg!` macro) | most actions |
| `expand` (macros of the action's text) | `msg`, `logdata`, `tag`, `redirect`, `setenv`, `setsid`/`setuid`/`setrsc`, `initcol`, `expirevar` |
| `set_server_log`, `set_audit_log` (then `set_save_message`, `set_no_audit_log`), `set_message`, `set_log_data`, `add_tag`, `set_severity` (the rule message) | `log`, `nolog`, `auditlog`, `noauditlog`, `msg`, `logdata`, `tag`, `severity` |
| `intervention_status`, `set_intervention_status`, `set_intervention_url`, `disrupt`, `reset_intervention`, `highest_severity`, `set_highest_severity` | `deny`, `drop`, `redirect`, `pass`, `status`, `severity` |
| `skip_next`, `skip_after`, `allow` | `skip`, `skipAfter`, `allow` |
| one setter per `ctl:` setting, `set_request_body_processor` / `set_request_body_type` | the 13 `ctl:` actions |
| `set_resource`, `set_session_id`, `set_user_id`, `init_collection`, `collection_key`, `expire`, `set_env` | `setrsc`, `setsid`, `setuid`, `initcol`, `expirevar`, `setenv` |

Each operation is the statements the action ran itself before, in the
same order; `disrupt` is the three statements `deny`, `drop` and
`redirect` shared (disruptive intervention, disruptive rule message, the
intervention's log line). `ctl:requestBodyProcessor=URLENCODED` keeps
setting the body *type* where JSON and XML set the processor, as in C++.

Three actions are part of the engine and reach the transaction with
`ActionContext::engine()`: `setvar` (resolves and writes any variable),
`exec` (runs Lua with the transaction) and `block` (runs the phase's
default disruptive actions in the same context). Everything else is
written against the context only, which is what lets those actions move
to a crate later (step 2 of `PLAN.md`).

The call sites were rewritten from the compiler's errors. The
differential test is identical (582,671 debug log lines; outputs with
and without the debug log), and so are the C library's symbols, SONAME
and NEEDED.

## Audit log rendering in `audit_log::format`

The three renderers moved out of `transaction.rs` (third step of
splitting the transaction, see `PLAN.md`) into `crates/modsecurity/src/audit_log/format.rs`,
as functions of the transaction they read:

| Was (`Transaction` method) | Now |
|---|---|
| `to_old_audit_log_format` | `format::native(t, parts, trailer, prefix)` |
| `to_old_audit_log_format_index` | `format::native_index_line(t, filename, size, md5)` |
| `to_json` | `format::json(t, parts)` |

The bodies moved statement for statement (`self` became `t`), with their
helper `cstr_prefix`. The three writers (`serial`, `parallel`, `https`)
call them; `transaction.rs` lost about 290 lines.

Before the move, the differential test gained an audit log pass (commit
"Compare the audit logs in the differential test"): Serial native with
every part, Serial JSON, and Concurrent (index and entries), compared
with C++ after normalizing dates, boundaries, storage paths and the
entry md5. It was identical before the move and is identical after; the
parent's and this build's logs are also identical to each other.

## Actions are a closed enum

`RuleAction` (`crates/modsecurity/src/actions/rule_action.rs`) has one variant per action
type, 49 in all; it replaces `Box<dyn Action>` / `Arc<dyn Action>` in
rules, `SecDefaultAction` lists and `SecRuleUpdateActionById`, and the
parser enum of the same name, whose `Other(Box<dyn Action>)` held
everything without a slot of its own. A macro declares the variants and
generates the `From` conversions (the parser's `other(x)` is
`x.into()`), `Debug` (the action's own, so printed configurations are
unchanged) and the dispatch of `name`, `kind`, `is_disruptive`,
`configure` and `evaluate`, as a `match`.

The `Action` trait stays as the interface each action type implements,
without its three downcast hooks; their callers match instead:

| Hook | Now |
|---|---|
| `as_transformation` | `RuleAction::Transformation(t)` (`as_transformation()`, `is_transformation_none()` on the enum) |
| `is_block` | `matches!(a, RuleAction::Block(_))` |
| `xml_namespace` | `RuleAction::XmlNs(x)`, through `RuleWithActions::xml_namespaces`, which replaces `actions_by_name` (its only caller looked for `xmlns`) and keeps its order and its test of the name as written |

Rule evaluation order, the slots of `RuleWithActions` and every action's
behavior are unchanged. The differential test is identical (debug log,
outputs, audit logs), as are the C library's symbols, SONAME and NEEDED.

## `@rbl`, `@validateDTD` and `@validateSchema` in the operators crate

Three of the five operators left in the engine needed the transaction
for one thing each, which the operators' `Context` now offers:

| Operator | Needed | `Context` method |
|---|---|---|
| `@rbl` | `SecHttpBlKey` (the key of httpbl.org lookups) | `httpbl_key()` (empty when not set) |
| `@validateDTD`, `@validateSchema` | the document the XML body processor parsed | `xml_document()` (the document and its well-formedness flag; with the `libxml2` feature) |

They moved in two commits, as the other extractions: first the
methods on the engine's `MatchContext` and the operators rewritten
against them (`@rbl`'s logging helpers take the context instead of an
optional transaction), then the files into `modsecurity-operators`, whose
`Context` trait gained the two methods. The crate gains a `libxml2`
feature (enabled by the engine's) and the `dns-lookup` dependency
(`getaddrinfo`, as before). Their `init` finds the DTD or schema
through `Resources::find`, which the engine implements with the same
lookup as before.

`@geoLookup` (fills the `GEO` collection from the rule set's database)
and `@inspectFile` (runs Lua with the transaction) stay in the engine;
the engine's `op_dbg!` macro, now unused, is gone. The tests that need
an XML document parsed by a transaction stay in the engine and build
the operators through `operators::operator::instantiate`; `@rbl`'s test
runs against the crate's `TestContext` and now also checks the
`SecHttpBlKey` prefix.

## Collections in their own crate, on a shared-types crate

Two crates below the engine (PLAN.md step 3):

| Crate | Contents | Depends on |
|---|---|---|
| `modsecurity-types` | `VariableValue`, `VariableOrigin`, `KeyExclusion` / `KeyExclusions` (from `variables/variable.rs`) | `modsecurity-native` (the regex exclusions) |
| `modsecurity-collections` | all of `src/collection`: the `Collection` trait, `Persistent`, `compartment_key`, the in-memory and LMDB backends (`lmdb` feature), the per-transaction bindings (`Collections`) and the `TX` variables | `modsecurity-types`, `modsecurity-native` (regex, LMDB), `modsecurity-compat` (the multimap), `libc` (LMDB errno values, with `lmdb`) |

The engine keeps its paths: `crate::variable_value`,
`crate::variable_origin` and `crate::collection` are the crates'
modules (`pub(crate) use`), and `variables::variable` re-exports the key
exclusions, so the rest of the engine did not change. The files moved as
they were, except:

- methods the engine calls became `pub` (they were `pub(crate)`), and the
  `allow(dead_code)` markers for items only the `lua` or `lmdb` builds
  used are gone (public items of a library are not dead code);
  `Persistent::from_name` is no longer behind the `lua` feature;
- `Persistent::variable` (builds the engine's `COL`, `COL:key`, ...
  targets) cannot be an inherent method of a type of another crate: it
  is `variables::persistent::variable(collection, selector)`;
- a test of the LMDB backend names its keys with the time from `std`
  rather than the engine's `utils::system::now`.

The persistent collection format (`CollectionData::serialize`) moved
unchanged. The key exclusions got their first test.

## One name table per family

PLAN.md step 4. Each family's names now live in one place; where two
lookups remain, they differ on purpose (as in C++) and sit side by side.

**Operators.** The parser's `operator_name` table became
`modsecurity_operators::seclang_operator`, next to `instantiate`: for each
name of the grammar, the name to build it by, whether it takes a
parameter, and the ones recognised but "not yet supported". The two stay
distinct, as the C++ grammar and `Operator::instantiate` are: `@pmf` is
`@pmFromFile` for the grammar but the `PmF` operator for `instantiate`,
`@noMatch` is not a SecLang operator, `@validateHash` / `@gsbLookup` /
`@rsub` are rejected by the grammar only. A crate test checks that every
operator the grammar accepts can be built.

**Variables.** `src/variables/names.rs` has the variables of the
transaction once: `SINGLE` (token, the name SecLang shows, the field,
whether SecLang and Lua know it), `SETS` (22 multi valued variables) and
`NAMES` (the three `*_NAMES` proxies). `new_variable` and Lua's lookups
by name (`string_match_resolve`, `string_match_resolve_multi`) read them
instead of three hand-written lists (the multi valued variables were
written out three times, the single ones twice). The differences of the
C++ lookups are columns of the table or stated in the code:

- Lua knows neither six `MULTIPART_*` flags nor `STATUS`; its `RESOURCE`
  is `setrsc`'s single variable, SecLang's the persistent collection;
- SecLang names `UNIQUE_ID` `UNIQUEID` and `REQBODY_PROCESSOR_ERROR_MSG`
  `PROCESSOR_ERROR_MSG` (the C++ class names);
- Lua compares `REQUEST_HEADERS_NAMES` / `RESPONSE_HEADERS_NAMES` with the
  whole name, key included (so only the keyless form is found), and its
  single-value lookup never finds the `ARGS*_NAMES` proxies (same
  comparison); `AnchoredSetVariableTranslationProxy::resolve_first`, used
  only by that unreachable branch, is gone.

Before the old lookups were deleted, a test ran both old and new on
every name of the tables and of the special variables (101 names), as
written, lower case and mixed case, with no key, `:k`, `.k`, `:x` and
`:`, for both Lua lookups (values and errors) and for `new_variable` with
the four kinds of selector (variable name and values), in a transaction
where every variable has a distinct value: identical. (A flag flipped in
the table makes it fail.) A smaller test of the differences above stays.

## Engine modules grouped (PLAN.md step 5)

The crate root had 25 files, one per C++ header. Four moves, each
rewriting paths only (no code changed; the public API and
`modsecurity::internal` are unchanged):

| Was | Now |
|---|---|
| `rule.rs`, `rule_marker`, `rule_message`, `rule_script`, `rule_unconditional`, `rule_with_actions`, `rule_with_operator` | `rule/` (`mod`, `marker`, `message`, `script`, `unconditional`, `with_actions`, `with_operator`) |
| `rules_set.rs`, `rules_set_phases`, `rules_set_properties`, `rules_exceptions` | `rules_set/` (`mod`, `phases`, `properties`, `exceptions`) |
| `anchored_variable`, `anchored_set_variable`, `anchored_set_variable_translation_proxy`; the `variable_value` / `variable_origin` re-exports | `variables/` |
| `modsecurity.rs` (`modsecurity::modsecurity`) | `instance.rs` (`ModSecurity`, the log callback types, version and log-property constants) and `phases.rs` (`Phases`, `NUMBER_OF_PHASES`) |

Ten files remain at the root: `lib`, `instance`, `phases`, `transaction`,
`intervention`, `debug_log`, `run_time_string`, `unique_id`,
`http_support`, `middleware`.

## `Regex` without integer results (PLAN.md step 6)

The PCRE2 wrapper (`modsecurity_native::regex`) answered with integers
and an error state the caller had to check:

| Was | Now |
|---|---|
| `Regex::with_options(..)` then `has_error()` | `Regex::compile(pattern, ignore_case, multi_line) -> Result<Regex, CompileError>` (the pattern as text, for the messages); `has_error` is private |
| `search(s) -> i32` (1 or 0), compared with `> 0`, `!= 0` or `<= 0`; the free function `regex_search` | `is_match(s) -> bool` |
| `search_one_match` / `search_global` -> `RegexResult { Ok, ErrorMatchLimit, ErrorOther }` | `-> Result<(), MatchError>` (`MatchLimit`, `Other`); a `Result` cannot be ignored silently |
| `search_match` (no callers) | removed |

`Regex::new`, `new_case` and `with_options` stay for the patterns of the
configuration whose errors the C++ code ignores (key exclusions,
`ARGS:/re/` selectors, `SecAuditLogRelevantStatus`, ...): an invalid
pattern still gives a regex that never matches, as documented on them.
`@rx` and `@rxGlobal` keep `Option<Result<Regex, CompileError>>`, so a
pattern that fails to compile is still reported when the operator runs;
`@verifyCC` fails its `init`, as before.

## Typed log flags

The Rust API took the C++ `LogProperty` and `LogMessageInfo` values as
`i32` constants, and `RuleMessage::log` a status code where -1 meant "keep
the `%d` placeholder". They are `bitflags` types now:
`LogProperties` (`TEXT`, `RULE_MESSAGE`, `INCLUDE_FULL_HIGHLIGHT`) for
`ModSecurity::set_server_log_cb_with_properties`, and `LogParts`
(`CLIENT`, `ERROR_LOG_TAIL`) with an `Option<i32>` code for
`RuleMessage::log`. The bits are those of the C++ enumerations. The C API
never passed these values, so it is unchanged.

## Settings declared once

`RulesSetProperties` had 23 `Option` fields for the single valued settings
(`SecRuleEngine`, `SecRequestBodyLimit`, ...), and `merge_properties`
merged each with a hand-written line: a new setting could be added without
its merge. They are now `RulesSetProperties::settings`, a `Settings` struct
declared by the `settings!` macro, which generates the fields and
`merge_unset` from one list. `SecRemoteRulesFailAction` stays outside: it
is not merged (as in C++).

## `Rule`, and the entries of a rule set

The type every part of the engine handles was called `RuleWithActions`,
after the C++ class, and `Rule` was an enum of that and `RuleMarker`. A
marker is not a rule (no actions, never chained): it is a position in the
rule list. So:

- `Rule` (`crates/modsecurity/src/rule/mod.rs`) is a `SecRule`, `SecAction` or
  `SecRuleScript`, told apart by `RuleKind::{SecRule, SecAction,
  SecRuleScript}`; `SecRule` (variables and operator) and `Script` are the
  parts only those kinds have (`rule::sec_rule`, `rule::sec_rule_script`).
- `rules_set::entry::Entry` is what a rule set lists: `Entry::Rule` or
  `Entry::Marker` (`rules_set::marker::Marker`).

Names only; no behavior change.

## An explicit "fails without a report"

Setting up the audit log could return an empty error string, which the
rule-set merge took to mean "failed, but C++ says nothing here; accept the
configuration" (a storage directory name with a NUL byte, which C++ cannot
pass to `mkdir`). That is now `audit_log::SetupError::{Reported(message),
Unreported}`, and `create_dir` returns `Option<String>` as its error. A
check for an empty error from the unicode map loader, which never returns
one, is gone. The other `String` errors stay strings: see "Decided
against" in `PLAN.md`.


## One debug log interface

Each extraction left its own copy of the debug log macro (`ms_dbg_a!`,
`act_dbg!`, `op_dbg!`, `mp_dbg!`, `xml_dbg!`, and two `_opt` forms), and
each context trait declared `debug_enabled` and `debug` again. There is now
one of each, in `modsecurity-types` (`debug.rs`):

- `DebugSink` has the two methods. `Transaction`, `ActionContext` and
  `MatchContext` implement it, and the context traits of the operators and
  of the multipart and XML processors have it as their supertrait.
- `ms_dbg!(sink, level, "...")` formats the message only when the level is
  logged, and takes the sink by value or by reference; `ms_dbg_opt!` takes
  an `Option`.

The operators and body crates depend on `modsecurity-types` for it. The
messages and their order are unchanged (the differential test compares
the debug log line by line).

## Typed audit log parts

The parts of an audit log entry were `i32` bit masks
(`AuditLog::A_AUDIT_LOG_PART` ... `Z_AUDIT_LOG_PART`, tested with
`parts & X != 0`). They are `audit_log::Parts` now, a `bitflags` type with
the same bit values (`Parts::A` ... `Parts::Z`, `Parts::DEFAULT`,
`Parts::from_letters`); the debug log still shows a set as its number
(`parts.bits()`).

- `ctl:auditLogParts` reads its letters when the rule is loaded, and a
  transaction keeps `(PartsChange, Parts)` instead of the text;
  `PartsChange::apply` replaces `AuditLog::add_parts` / `remove_parts`.
- `AuditLog::save_if_relevant` takes the parts. It took an `Option`, whose
  `None` meant "the configured parts, or all of them when none are
  configured" (C++ `m_parts` of -1); the one caller always passed them.
- The file and directory modes are `u32`, converted where the directive
  is read instead of where the files are created.

## One `Operator` trait

After the operators moved to their crate the engine still had its own
`Operator` trait, implemented by `@geoLookup`, `@inspectFile` and a
`Matcher` wrapper that forwarded every method to the crate's trait. The
engine's `operators::operator::Operator` is now an enum of those three
cases (`Matcher(Box<dyn modsecurity_operators::Operator>)`, `GeoLookup`,
`InspectFile`), so there is one operator trait, in the crate. The two
engine operators take the transaction directly, and
`MatchContext::transaction` (the way around the context) is gone.

## Workspace housekeeping

- The crates of the engine take `version`, `edition` and `license` from
  `[workspace.package]` (the nginx connector and the vendored libinjection
  keep their own versions).
- `modsecurity-collections` forbids `unsafe_code` like the other crates
  without C calls; it was the one that did not say so.
- `.github/workflows/ci.yml` runs `cargo fmt --check`, and clippy and the
  tests for the default, `--no-default-features` and `--all-features`
  builds. The differential test, the CRS suite, the fuzz targets and the
  benchmarks stay manual (they need the C++ library, nginx or an idle
  machine).

Not done: `[workspace.lints]` for `unsafe_code`. Cargo applies a package's
lints to all its targets, and the engine's regression runner
(`crates/modsecurity/src/bin/regression_tests.rs`) sets an environment variable, which is
`unsafe`; the `#![forbid(unsafe_code)]` attribute on each library says
exactly what is meant.

## The multipart parser, reworked inside

The parser was the C++ one transcribed: 15 `flag_*` integers used as
booleans, integer states, a fixed buffer with a write position and a
"bytes left" counter, a four byte `reserve` whose first byte was a count,
and five functions of 180 to 300 lines. It is the same line-oriented
state machine with the same C string rules, written with Rust types:

- `multipart/` is a directory: `mod.rs` (the state machine over the lines,
  and what is reported when the body ends), `content_type.rs` (the
  boundary from the Content-Type header), `part.rs` (a part: its header
  lines and its data), `content_disposition.rs`, `tmp_file.rs`.
- The flags are a `Flags` struct of `bool`s (`unmatched_boundary` keeps its
  0/1/2), the states are `PartState` and `LineEnd`, the buffer is a
  `Vec<u8>` holding the line, and the line break held back between pieces
  of data is a `&'static [u8]` (`b""`, `b"\n"` or `b"\r\n"`).
- `Multipart::fail` logs an error and records it, where each of about 30
  places formatted the message twice. The flags are reported from a list.
- The longest function is 120 lines (`read_boundary`); the others are
  under 75.

`count_boundary_params` returns `usize`. The parser's behavior is
unchanged, checked three ways:

- `tests/multipart.rs` runs the parser alone with a recording context
  (`tests/support`) on 54 bodies and compares everything it reports with
  `tests/data/multipart.trace`, written by the parser before the rework.
- While reworking, a copy of the old parser ran next to the new one on
  the body fuzz corpus (2555 inputs) and on mutations of it, in one piece
  and in chunks, with uploads off, saved, kept, limited and failing:
  613,040 bodies, then 313,045 more after the last change, all with
  identical traces. (That comparison was a scratch test; it is not in the
  repository, since it needs the old code.)
- The differential test against C++ and the `body` fuzz target.

## The actions by name, in the actions family

The parser built the actions with a plain value in a 173-line `match` of
its builder (`plain_action`, with `ctl` and `macro_action` next to it): the
last name table that was not with its family. It is
`actions::seclang` now:

- `PLAIN` is a table: for each action name, the values it takes (`bare`,
  `number`, `quoted_text`, `word`, ...: the token shapes of the C++
  scanner, each a small function) and how it is built.
- `plain(name, text)` and `with_macros(name, string)` return the action or
  the message to report. `ParsedAction` and `split_actions` moved with
  them.
- `ctl:auditEngine=On|RelevantOnly` makes the audit log set itself up even
  when `SecAuditEngine` is off. The parser still does that, from the
  action built (`AuditEngine::status`), where the table used to reach into
  the parser's properties.

Compared with `parser::tests::dump_outcomes` (see its documentation): the
real configurations and 9915 generated lines build the same, byte for
byte, before and after.

## The setting directives, declared once

A directive that is a keyword and a value was spread over three places of
the parser's builder: a table from the keyword to an `Effect` and the
patterns of its value, the `Effect` enum (60 variants), and two long
`match`es from the `Effect` to what it does. And the patterns themselves
(a second, hand-written lexer next to the grammar) had no tests.

- `modsecurity_seclang::value` has the shapes of values: `Class`,
  `Pattern`, `Extract`, and `read` / `word`, which give the value or say
  what is wrong with the text (`Refused::NotAValue`, `Refused::Trailing`).
  The helpers that trim a value (`sanitize`, `remove_brackets_if_needed`)
  moved there from the engine's `utils::string`. Nine unit tests cover the
  shapes and the quirks they keep from the C++ scanner (`SecWebAppId "my
  app"` is `my app"`, checked against the C++ library).
- `crates/modsecurity/src/parser/settings.rs` has one entry per directive: how its value is
  written, and what it does (a function, `Ignored` or `Unsupported`). The
  `Effect` enum, `apply_choice` and `apply_value` are gone.
- `crates/modsecurity/src/parser/build.rs` went from 1604 to 551 lines over this and the
  previous section.

`parser::tests::dump_outcomes` is byte-identical before and after; a
planted change in one setting changes 147 lines of it.

## Leftovers of the extractions

- The engine's manifest listed `bstr` and `libinjection`, which nothing
  in it uses any more.
- Three modules were shells. `engine/` held only Lua: it is `src/lua.rs`.
  `request_body_processor/` re-exported the `modsecurity-body` crate and
  held the tests through a transaction: the engine names the crate, and
  the tests are `transaction/body/tests/`. `utils` re-exported `regex`,
  `libxml2`, `base64`, the URL decoder, `json` and `unordered_multimap`
  from three crates: their users name the crates.
- The layout table of `MIGRATION.md` described the tree as first ported;
  it shows where the C++ code is now.

## Request body processing in steps

`Transaction::process_request_body` was one function of 202 lines: it
chose a processor, ran it, reported its result in four copies of the same
few lines, checked whether the rules get the body, and set the body
variables. It is 20 lines now, and `transaction/body.rs` has the steps:

- `request_body_processor` says which `Processor` parses the body (`Xml`,
  `Json`, `Multipart`, `UrlEncoded`, `Missing` for a known type without a
  processor, `None`);
- `parse_xml_body` and `parse_json_body` return `Result<(), String>`, and
  `set_reqbody_result` reports any of them (`REQBODY_ERROR`,
  `REQBODY_PROCESSOR_ERROR` and their messages); `parse_multipart_body`
  also reports form data over `SecRequestBodyNoFilesLimit`;
- `request_body_access` and `set_request_body_variables` are the two
  steps after parsing.

The XML and multipart processors write to the transaction while they read
the body, so the body was copied for them. It is taken out of the
transaction for the call and put back instead (nothing reads it
meanwhile).

Checked by running the old function (kept as a test-only method for the
comparison, then removed) and the new one on the body fuzz corpus as each
of six content types and none, with the body limit and body access
settings and `ctl:requestBodyAccess` varied: 76,636 requests with the
same debug log at level 9 and the same intervention.

## Actions are given their name and payload

The text of an action was split twice: the parser's table checked the
shape of `name:value`, then each action's constructor split the same text
again (`name_and_payload` or `name_of`, in about 50 constructors). The
constructors now take what they need: `Skip::new(name, payload)`,
`Deny::new(name)`, `InitCol::with_rts(name, payload, string)`. The text is
split in two places, `actions::seclang::plain` and the parser's `initcol`;
`name_of` is gone.

An action still keeps its name as written (`DENY` stays `DENY`): the
debug log prints it, and `block` and `setvar` are recognised by it.

`parser::tests::dump_outcomes` is byte-identical before and after.

## A type for rule ids

A rule's id was an `i64` compared in five places with the `i32` ids of
the `ctl:` actions through `as i64`, looked up as an `f64` for the
`SecRuleUpdate...ById` directives, and narrowed with an unexplained `as
i32` for `SecRuleRemoveById`. `rule::Id` wraps the `i64` and has each of
those comparisons as a method that says what C++ does there (`is`,
`is_within`, `as_number`, `narrowed`). Its `Debug` and `Display` print
the number, so logs and dumps are unchanged.

The narrowing is C++ behavior (`RulesExceptions::contains(int)` is given
the 64 bit id): rule 4294967297 is removed by `SecRuleRemoveById 1`, but
not by `ctl:ruleRemoveById=1`. Checked against the C++ library; a test
keeps it.

Severities, status codes and skip counts stay `i32`: the directives
accept any `int` for them, as in C++, so a narrower type would change
what is accepted.

## The nginx connector: handlers as safe code

The connector was the C module transcribed: each handler was one `unsafe`
block reading and writing nginx's structures through raw pointers. Now:

- `connectors/nginx/src/nginx.rs` is nginx as the handlers see it:
  `Request` (made from the pointer nginx gives a handler; the connection,
  the request line and headers, the request body, the response headers
  nginx will send, the module's configuration and context slots), `Log`
  and `Buffers` (the buffers of a chain). Every access to an nginx
  structure is in a method there, with its `SAFETY` comment.
- The handlers are an `extern "C"` entry point that makes the `Request`
  and finds the context, and safe functions for the work:
  `process_request_line_and_headers`, `next_step`, `inspect_body`,
  `inspect_headers`, `process_intervention`.
- The access handler no longer holds a reference to the context while
  nginx reads the request body: that call can run
  `ngx_http_modsecurity_request_read`, which reads the context.
- `Ctx::create` and `Ctx::find` replace the two free functions; the
  context no longer keeps the request pointer (nothing read it).

The directives, the phases and what is sent to ModSecurity, in which
order, are unchanged. The number of `unsafe` blocks is not lower (they
are smaller, one per nginx access): what changed is where they are.

The files are named after what they hold, not after the C files:
`module.rs`, `context.rs`, `access.rs`, `header_filter.rs`,
`body_filter.rs`, `log.rs`, `intervention.rs`, `nginx.rs`. The exported
`ngx_http_modsecurity_module` symbol keeps its name.

## `@geoLookup` in the operators crate

`@geoLookup` stayed in the engine when the operators were extracted,
because it reads the rule set's database and fills the transaction's
`GEO` collection. It is in `modsecurity-operators` now
(`geo_lookup.rs`), with the database type (`GeoDb`, was
`utils::geo_lookup`) and a `maxmind` feature that the engine's feature of
the same name enables. The operator's `Context` has two more methods:
`geo_db`, the database of `SecGeoLookupDb`, and `set_geo`. The rule set
still owns the database (the parser opens it, merged rule sets share
it); the tests of that are with the directive, in `parser/settings.rs`.

The engine's `Operator` is a matcher of the crate or `@inspectFile`,
which stays: its Lua half runs the engine's Lua binding with the
transaction. The engine no longer depends on `maxminddb` and
`dns-lookup` itself.

## `@ipMatch` without the C++ crit-bit tree

The port of the C++ crit-bit tree (`modsecurity_compat::msc_tree`, about
650 lines) is gone, and with it the `ipmatch-prefix-trie` feature that
offered the alternative: the prefix tries are the only implementation.
This changes which addresses match a list of overlapping networks (the
tree missed some): see "Intentional deviations from C++" in
`MIGRATION.md`.

The set is `modsecurity_operators::ip_set::IpSet`, in the crate of its
only user, and holds what `ip_tree::IpTree` and `msc_tree::TreeRoot` did.
`prefix-trie` and `ipnet` are dependencies of the operators crate; the
compat crate has no dependency left. The seven functions that read an
entry (four of them public, for the two implementations in two crates)
are three private ones: `parse_entry`, `parse_v4`, `parse_v6`.

The entries of a list are no longer read as C++ reads them either: an
entry is an address or `address/length`, parsed with the standard library
and `ipnet` (`parse_address`, `parse_entry`). Which lists load changes
with that (`/0` and `::1/128` are accepted, `/24abc` is not): the second
`@ipMatch` item of "Intentional deviations from C++" in `MIGRATION.md`.

## One `c_str`

"The bytes up to the first NUL byte" was written out in 21 places: four
named helpers (`cstr`, `cstr_prefix`, two `c_str`) and seventeen inline
`position(|&c| c == 0)`. There is one now,
`modsecurity_compat::chars::c_str`, used by the engine and the operators,
body and transformations crates. `modsecurity-native` (below the compat
crate) and the nginx connector (a C boundary of its own) have one private
copy each, and the C API's `strdup` keeps its own cut.

No behavior changed. Each remaining use is a place where C++ hands a
string to C code, so what follows a NUL byte is ignored there: the audit
log, Lua, `@inspectFile`'s argument, `@rbl`, `@geoLookup`, `@fuzzyHash`
lists, `@detectSQLi`'s fingerprint, the multipart parser, base64
decoding, regular expression patterns, the unicode map file, downloaded
rules, the HTTPS audit log body. Whether each of those should keep that
is a question of behavior, case by case.

## `@pm` without the C++ matcher

The port of ACMP (`modsecurity_compat::acmp`, 460 lines) is gone, and
with it the `pm-aho-corasick` feature: the `aho-corasick` crate is the
only phrase matcher of `@pm`, `@pmFromFile` and `@pmf`, and a required
dependency of the operators crate. This changes which phrases are found
and reported: see "Intentional deviations from C++" in `MIGRATION.md`.


## Helpers that were one standard call

Helper functions that only called one standard function under another
name are gone, and their callers call the standard one:
`valid_hex` (`u8::is_ascii_hexdigit`, 20 calls), `lossy`
(`String::from_utf8_lossy`, 41), `tolower` and `toupper_str`
(`to_ascii_lowercase` / `to_ascii_uppercase`, 8), `double_to_string`
(`format!("{:.6}", x)`, 3), `asc_time` (`strftime_local(t, "%c")`), and
`random_number` / `generate_transaction_unique_id` (one `random_range`
call; `utils/random.rs` is gone).

`utils/md5.rs` and `utils/sha1.rs`, where MD5 was defined in terms of a
generic type of the SHA-1 file, are `utils/hash.rs` with two functions,
`md5_hex` and `sha1_hex`.

Kept, because they are not a standard call: `isodigit` (the standard
`is_ascii_octdigit` is not stable), `is_space` (C's `isspace` includes
the vertical tab, `is_ascii_whitespace` does not), `find` / `find_from`
(a search in bytes), `x2c`, `hex2dec`, `chomp`, `limit_to`, and the C
number conversions of `cnum`.

## Rule ids are integers

The `id` action kept its value as an `f64`, parsed like C++ `std::stod`
and checked by printing it back with `%.40g`, for which
`cnum::format_g` (and a test helper calling `snprintf`) existed. It is
an `i64` parsed by the standard library; `format_g` is gone. Which ids
are accepted changes at the edges: see "Intentional deviations from C++"
in `MIGRATION.md`.

## One way to read a rule id

`rule::Id::parse` reads an id for the `id` action,
`SecRuleUpdateTargetById` and `SecRuleUpdateActionById`; the two
directives kept a C++ `double` (`cnum::stod`), and their tables were keyed
by its bit pattern. They are keyed by `rule::Id` now, the code page of
`SecUnicodeMapFile` is a `u32`, and `stod` is gone. See "Intentional
deviations from C++" in `MIGRATION.md`.

## A NUL byte is a byte

`chars::c_str` (cut at the first NUL byte) is left only where a value
goes to C as a C string or where a test of the original suite expects
the cut (`t:base64Decode`). The multipart parser no longer reads its
lines and headers as C strings: `c_at` and `c_starts_with` are gone, the
cursor of the Content-Disposition parser gives `Option<u8>`, and "the end
of the line" is the end of the slice. See "Intentional deviations from
C++" in `MIGRATION.md`.


## The rule plan (step 1)

A rule alone does not say what runs: its transformations depend on
`SecDefaultAction` and `SecRuleUpdateActionById`, its targets on the
`SecRuleUpdateTarget...` directives, and the `SecRuleRemove...` directives
decide whether it runs. The evaluation used to work all of this out for
every rule of every transaction (`Rule::for_each_transformation`,
`SecRule::final_vars`, the removal checks of `RulesSet::evaluate`).

`rules_set::plan` works it out once per rule set: `Plan::compile` gives,
for each phase, the steps (`Step::Marker`, `Step::Rule` with a `Link` per
rule of the chain, `Step::Removed`), and a `Link` holds the rule's
effective transformations, their path, and its targets. `RulesSet::plan`
compiles it the first time a transaction needs it and a new load or merge
discards it. The evaluation follows the plan and only looks at what a
transaction can change (`ctl:` actions).

Step 2 added what the rule set contributes to a rule's actions: a `Link`
also holds the `SecDefaultAction` actions that run on a match, the
disruptive one (which is what `block` runs: `Block` has no behavior of
its own any more, the rule runs `Link::block_actions`), and the actions
`SecRuleUpdateActionById` adds. Whether a rule "contains block" is the
rule's own flag: the code that looked for a `block` among the
transformations that `SecRuleUpdateActionById` adds could never find one
and is gone.

Not in the plan: the rule's own actions stay in the rule, in the slots
`Rule::new` sorts them into, and the variables and operators themselves.

## The run time actions of a rule: `rule::Actions`

A rule kept its run time actions in seven fields (the disruptive action,
`logdata`, `msg`, `severity`, the tags, the `setvar`s and the rest), and
the order they run in was spelled out by the function that ran them.
`rule::Actions` (`crates/modsecurity/src/rule/actions.rs`) holds them as they run: the
`setvar`s, which run on every match of the operator, and one list for a
matched chain, kept in order (tags, `severity`, `logdata`, `msg`, the
others as written, the disruptive action). The functions that run the
actions moved there from `rule/mod.rs`. No behavior change.

## A rule message is data; the logs render it

`RuleMessage` could only be turned into a log line: its fields were
private to the crate, so an embedder that wanted the rule id, the tags or
the severity of a match had to parse the text. It now has accessors for
the rule (`rule_id`, `rule_location`, `rev`, `ver`, `maturity`,
`accuracy`), for what the rule says about the match (`message`, `data`,
`severity`, `tags`, `is_disruptive`) and for what matched (`operator`,
`operator_parameter`, `variable`, `reference`). `Transaction::rule_messages`
gives every message of a transaction; the server log callback gets the
ones that do not interrupt when it asks for `LogProperties::RULE_MESSAGE`.

`rule/message.rs` became a directory: `mod.rs` is the message, `text.rs`
the error log line and the `H` lines of the native audit log, `json.rs`
the entry of `messages` in the JSON audit log (it was written out in
`audit_log/format.rs`). No behavior change.

## A staged API: `modsecurity::inspection`

`Transaction` has the shape of the C API: any of its `process_*` and
`add_*` methods can be called at any time, and nothing makes the caller
ask for the intervention after a phase. `inspection` puts the order in
types, on top of it: `Inspection` → `RequestHead` → `RequestBody` →
`ResponseHead` → `ResponseBody`. A step consumes its stage and gives
`Result<next stage, Blocked>`, so `?` carries an intervention out; the
logging phase runs when the last value of the exchange is dropped (after
the last step, when a `Blocked` goes away, on `abort(status)`, or when a
stage is abandoned).

The tower middleware is written with it (its tests are unchanged), and it
is what the README and the crate documentation show first. `Transaction`
is unchanged: the C API and the nginx connector use it directly.

## A rule id is a `u64`

`rule::Id` was a wrapper around an `i64` with `is(i32)` and
`is_within(i32, i32)`: the id was signed because the C++ field was, and
the two methods compared it with the 32 bit ids that `ctl:ruleRemoveById`
and `ctl:ruleRemoveTargetById` kept. Those actions now hold ids like
everything else, so `Id` is an alias of `u64`, and `rule::id` has the two
functions that say how ids are written: `parse` (one id) and `parse_list`
(the ids and ranges of `SecRuleRemoveById` and `ctl:ruleRemoveById`,
which each had a copy of that parser). A transaction keeps the rules
removed by `ctl:ruleRemoveById` as one list of ranges instead of a list of
ids and a list of ranges.


## Operators are built ready

An operator was made in two steps: `X::new(param)`, then a fallible
`Operator::init(file, resources)` that compiled the regular expression or
loaded the file. Between the two the value existed half built, and each
operator had its own answer for being evaluated in that state. Construction
is fallible instead: those constructors return `Result<Self, String>` with
the messages `init` had, and take the configuration file name and the
`Resources` when they need them. `instantiate` returns
`Option<Result<_, String>>` (`None`: no such operator), in the operators
crate and in the engine, and `@inspectFile` is built the same way. `@rx` and
`@rxGlobal` are one type, `Rx`, with two constructors.


## Fallible variable construction

`new_variable` returns `Result<Variable, VariableError>` (`Unknown`,
`InvalidRegex`); selector regexes are compiled by
`variables::selector_regex` with `Regex::compile`; `KeyExclusion::regex`
and `AuditLog::set_relevant_status` return errors the parser reports as
configuration errors. A merged audit log shares the compiled
relevant-status regex through an `Arc`.


## One parser and one comparison for names

`Persistent::parse` (case-insensitive) replaces `Persistent::from_name`
and is the only way collection names are read; `key_exclusions::same_name`
is the one comparison for removing a target by name. `ExpireVar` keeps its
expression parsed (`Expiry`) when it has no macro.


## Optional rule id and severity

`Rule::rule_id: Option<Id>`, `Rule::severity() -> Option<u8>`,
`RuleMessage::{rule_id, severity}` return `Option`; `Rule::logged_id()`
gives what logs print (0 for none). `IdMultimap::for_rule` and
`RulesExceptions::contains` take `impl Into<Option<Id>>`.


## SecDefaultAction across loads

`RulesSet::driver()` seeds each load's `Driver` with the phases that
already have a `SecDefaultAction`, so a second one for a phase is refused
across loads as within one.


## The nginx module exports its own module tables

`connectors/nginx/src/lib.rs` exports `ngx_modules`, `ngx_module_names`
and `ngx_module_order` (as `auto/module` generates them for the C module)
instead of `ngx::ngx_modules!`, whose order list is empty. The order is
that of the C module's `config`: the filters run after copy, headers and
postpone, and before gzip. The `ngx` crate is no longer a dependency;
configurations are moved into the nginx pool by `module::pool_move`, which
checks both allocations before writing. `test/nginx/smoke.sh` checks the
order in a running nginx.


## Panics stop at the C boundary

Every function nginx calls in the connector runs under
`nginx::catch_panic` (log, then a 500 or a configuration error), and every
`msc_*` function under `capi::catch_panic` (its error value). A
`CTransaction` wraps the engine's transaction with a `failed` flag: after a
panic, later calls do nothing and `msc_intervention` reports a disruptive
500 (fail closed). The C API
crate denies `clippy::undocumented_unsafe_blocks`. `msc_new_transaction*`
check for NULL, and `msc_rules_merge(x, x)` is a no-op returning 0.


## Rules are loaded as bytes

`RulesSet::load_bytes(&[u8], reference)` is the loading entry point
(`load`/`load_with_ref` are str wrappers), `RulesSet::load_file(&Path)`
takes file names that are not UTF-8, and `load_remote` loads the
downloaded bytes. The C API and the nginx directives use them.
`Driver::parse(&str)` is test-only.


## Hex digits are `Option`s; decoders without C sentinels

`modsecurity_compat::chars::{hex_digit, hex_pair}` replace `hex2dec` (-1),
`xsingle2c` and `x2c`. Every decoder that checks its digits uses them;
only t:hexDecode keeps its unchecked arithmetic, in hex_decode.rs, because
the unit suite expects it. `Base64::decode_forgiven` is one pass and
returns `Vec<u8>`. t:escapeSeqDecode decodes to `Option<(byte, len)>`.
`urldecode_nonstrict_inplace(_ext)` returns the invalid-escape count.
Outputs were compared with the old code on 1.57M generated inputs per
decoder before the old code was removed.


## Substring search is memchr's

`chars::find`/`find_from` use `memchr::memmem`. @contains, @containsWord
and @strmatch keep a `memmem::Finder` built in the constructor when their
parameter has no macro (`needle.rs`). The multipart parser uses
`chars::find`.


## libxml2 schemas and DTDs are parsed once

`libxml2::Schema` (Send) joins `Dtd` (now Send).
`Document::validate_schema` takes a parsed schema.
`libxml2::external_entities_allowed()` mirrors the thread's loader
setting. @validateSchema and @validateDTD keep the first file they load
with external entities allowed, behind a Mutex: libxml2 promises no
concurrent use, and DTD validation writes content models into the DTD.
With external entities off they load, and fail, per evaluation as before.


## libinjection results are a `Detection` enum

`libinjection_adapter::{detect_sqli, detect_xss}` return `Detection<F>
{Clean, Attack(F), ParserError}`. The per-thread overrides that force
parser errors in the unit suite are in the `#[doc(hidden)]
libinjection_adapter::testing` module, re-exported through
`modsecurity::internal::libinjection_testing`. libinjection_utils is
merged into the adapter.


## Benchmarks compare named builds

`test/benchmark/build_variant.sh NAME [REV]` builds the C API library of a
commit (in its own worktree) or of the working tree into
`target/benchmark/variants/NAME`; `run_library.sh` runs the `VARIANTS` it
is given, interleaved over `REPS` rounds, and `summarize.py` prints best
and median per scenario against the first variant. `run_nginx.sh` checks
the status of every response and fails on an unexpected one.


## Body processors: argument-name allowance

`crates/modsecurity-body/src/names.rs` (`NameBudget`) bounds the total
size of the argument names a JSON or XML body may produce: 1 MiB plus 64
bytes per body byte. JSON takes it per `Json::parse` call; XML grows it
with each `process_chunk`. Exceeding it is a processor error (see
MIGRATION.md).


## Multipart field values

`PartKind::Field` holds nothing: a field's data goes straight into
`MultipartPart::value` as it is read, instead of one allocation per line
joined at the part's end. `Multipart::process` takes the body in pieces
with each piece's offset and gives the same results as the whole body
(test `one_byte_at_a_time`).


## In-memory collection sweep

`InMemoryPerProcess` deletes keys whose entries have all expired when an
insert brings the map to twice what the last sweep left (at least 1024
entries); readers still purge what they meet. Constant cost per write on
average; memory stays within about twice the live entries.


## modsecurity-openapi

`crates/modsecurity-openapi` validates an HTTP request against an OpenAPI
3.0.x or 3.1.x document: the route and method, the path, query, header and
cookie parameters, and JSON, form-urlencoded and XML bodies against their
schemas (`CompiledSpec`, `match_operation`, `validate_parameters`,
`validate_body`). It was moved from OpenShield
(https://github.com/meirdev/openshield, `crates/openshield-openapi` at
01d92c1, renamed; the code as it was there, formatted to this
repository's rustfmt settings), with its 418 tests; the fixtures derived
from libopenapi-validator keep their MIT license
(`LICENSE-libopenapi-validator.md`).

It depends on no crate of the workspace. The engine uses it for
`SecOpenApiSpec` (feature `openapi`, on by default; module
`crates/modsecurity/src/openapi`): the document is compiled when the rules
load and shared by the transactions (`Settings::openapi_spec`, an `Arc`
like the GeoIP database, inherited by a child rule set that sets none).
The engine validates and the rules decide, as with `REQBODY_ERROR`: the
results are variables (`OPENAPI_*`, see MIGRATION.md), filled before the
rules of phase 1 (operation, parameters) and of phase 2 (body), so no rule
evaluation step changes. The body is validated from the raw request body,
whatever body processor ran. Without a document the only cost on the
request path is the check that there is none. Its dependencies
(jsonschema, serde_yaml, matchit, roxmltree, ...) come into the default
build of the engine and the C library with the feature; serde_yaml is no
longer maintained and is to be replaced.

## modsecurity-body public API

Only what the engine uses is public: the three processors with their
`Context` traits, and for multipart `Flag`, `Entries`, `Uploads`,
`Parsed` and `TmpFile` (`path`, `delete`). `Xml::has_doc` is gone (use
`document().is_some()`).


## SecLang values without what surrounds them

Directive values used to be matched together with the white space and
quotes around them and then cleaned afterwards, as Strings (`sanitize`,
`remove_brackets_if_needed`), in five places: the setting reader,
SecMarker, `build.rs`'s SecRuleUpdate.../SecRuleScript paths (which first
re-attached `Value::lead`), `rule::id::parse_list`, and Include. Now each
pattern of `value::read` captures its value as a slice of the line
(`value::Match`). The only choice left is `value::Quotes` (whether single
quotes are quotes). The grammar gives update selectors and script paths
unquoted. The cleaning helpers, `Extract`/`Part`, `Value::lead` and
`parser_sanitizer` are gone. The refactor commit was checked against the
old reader on 316.6M generated inputs and the old engine on 4.2M generated
lines, with identical results. The quirks the old code kept were removed
in three separate behavior-change commits (see MIGRATION.md).


## Interventions

`intervention.rs` has the public `Intervention` (status, url, log as a
`String`: what `Transaction::intervention` hands out, always disruptive;
no `Default`, no `disruptive` field) and the internal
`PendingIntervention` enum (None / Status / Disruptive). An
`InterventionLog` holds a fixed text or a rule message's line in two parts
around the status code. Actions use `ActionContext::disrupt(status, url)`
and `intervention_status() -> Option<u16>`. The C API sets `disruptive =
1` when it fills its struct.


## AnchoredVariable

Fields are private; the value lives only in its `VariableValue`, and
`value()`/`offset()` read it. `set*` replaces the origin;
`set_adding_origins` is for values computed from several places
(ARGS_COMBINED_SIZE, FILES_COMBINED_SIZE). `VariableValue::clear_origins`
was added.


## Body append

`Transaction::append_body(BodyDirection, buf)` holds the limit logic for
both bodies; `append_request_body`/`append_response_body` keep their debug
lines and the response's content-type check.


## Middleware streaming

The middleware reads bodies frame by frame up to the end or the limit
(`inspection::{RequestBody,ResponseBody}::limit_reached`) and passes them
on as `middleware::InspectedBody<B>`, which is the frames read and then
the rest. The inner service takes `Request<InspectedBody<ReqBody>>`, and
`ResponseBody<B> = Either<Full<Bytes>, InspectedBody<B>>`. Trailers are
forwarded.


## Types

`ArgumentOrigin` {Get, Post, Json, Xml}; `Option<RequestBodyType>`
{Multipart, UrlEncoded} for the Content-Type and
`Option<RequestBodyProcessor>` {Json, Xml} for `ctl:requestBodyProcessor`;
`Outcome::highest_severity: Option<u8>` with `highest_severity_value()`
giving 255 when none.


## Transaction variables declared once

Each variable of the transaction (`REQUEST_METHOD`, `ARGS`, ...) used to
be written three times: a field of the struct, its name in the
constructor, and a row of the lookup tables (`variables/names.rs`) that
repeated the name and the field. `variables/table.rs` now has one line
per variable, `field: "TOKEN"` plus the row fields that differ from the
defaults (`{ lua: false }`, `{ name: "UNIQUEID" }`), and a
`macro_rules!` makes the struct (`TransactionVariables`), its
constructor and the rows (`SINGLE`, `MULTI`). SecLang-only aliases
(`STATUS`, `STATUS_LINE`, `MULTIPART_SEMICOLON_MISSING`) are rows
without a field.

`ARGS_NAMES`, `ARGS_GET_NAMES` and `ARGS_POST_NAMES` are no longer fields
holding a proxy: a multi valued variable declared with `names` stores the
name values, and `MultiVariable::names()` is the view that resolves them.
The proxy's other path (translate the whole result list when it was not
empty) was unreachable, since every caller passes an empty list, and is
gone.

The C++ names went with it: `TransactionAnchoredVariables` is
`TransactionVariables`, `AnchoredVariable` is `SingleVariable`
(`variables::single`) and `AnchoredSetVariable` is `MultiVariable`
(`variables::multi`).


## Matched variables and `ctl:` removals have one owner

`MATCHED_VAR`, `MATCHED_VAR_NAME`, `MATCHED_VARS` and
`MATCHED_VARS_NAMES` were set by `SecRule::update_matched_vars` and
cleared by `RulesSet::clean_matched_vars`, each reaching into the
transaction's variables. They are `TransactionVariables::record_match`
and `clear_matches` now.

`CtlOverrides` moved to `crates/modsecurity/src/transaction/ctl.rs` with its constructor
and the three questions its callers asked by reading its lists:
`removes_rule_id`, `removes_rule_by_tag` and `removes_target`. The
target predicate was written twice in `sec_rule.rs` (for a target and
for a value); it is written once.


## Rule evaluation in `crate::eval`

How rules run was spread over the types they are made of:
`RulesSet::evaluate` (the phase walk), `Marker::evaluate`, `Rule::evaluate`,
`evaluate_with_message`, `evaluate_base`, `execute_transformations` and
`perform_logging`, `SecRule::evaluate`, `sec_action::evaluate`,
`Script::evaluate`, and the action runners of `rule/actions.rs`, each
passing the rule, its `Link`, the transaction and the rule message to
the next. The evaluation state (`EvalState`, `EvalScratch`) was in
`transaction.rs`.

All of it is in `crates/modsecurity/src/eval/` now:

- `mod.rs`: `EvalState` and `EvalScratch`;
- `phase.rs`: the walk over a phase (skip, `skipAfter` and markers,
  `allow`, removed rules, the stop after a disruption);
- `rule.rs`: `RuleRun`, one rule being evaluated (rule, `Link`, the
  plan of its chain, transaction, rule message), with the `SecAction`
  and `SecRuleScript` kinds, the transformations and the logging;
- `sec_rule.rs`: the `SecRule` kind;
- `actions.rs`: the actions on a match and on the chain's match.

`rule/` and `rules_set/` hold what the configuration says and the
queries asked of it at load time; `rule/sec_action.rs` is gone. A
`SecRuleScript` still keeps the matched values (`capture`) of the rule
before it, as before: only `SecRule` and `SecAction` clear them.


## `Rule`: `Chain` and `Metadata`

A rule's place in a chain was three fields: `is_chained` (the `chain`
action), `chained_rule_child` and `chained_rule_parent`, a bool whose C++
name (a pointer there) suggested a rule. They are one `Chain`:
`continued`, `next` and `is_continuation`. What a rule says about itself
for the logs (`rev`, `ver`, `accuracy`, `maturity`) is a `Metadata`.
Renames only.


## A redb backend for the persistent collections

`modsecurity-collections` has a third backend, `backend::redb::Redb`,
behind the opt-in `redb` feature (the engine's feature of the same name).
It keeps the collections in `./modsec-shared-collections.redb`, opened in
redb's multi-writer mode (stable since redb 4.5): any number of
processes read and write it, one write transaction at a time, as nginx's
workers do with LMDB's file. Records are `CollectionData::serialize`,
as with LMDB, in one table of byte keys; keys are walked in order, so
the prefix and regex lookups work as LMDB's. With both features on,
redb is used. The default stays LMDB until the two have been compared
in production-like use.

`StorageError` carries a text (`cause`) instead of an LMDB code, so
that a backend reports what its storage said; LMDB's is `code N`, the
same debug log line as before.

Measured on 2026-11-24 (WSL2, ext4; 100 keys x 10 rounds of
`resolve_first` then `store_or_update_first` per process, as
`setvar:ip.x=+1` does; durability is a sync on every commit in both):

| | LMDB | redb |
|---|---|---|
| read, one process | 4.7-8.0 us | 15.3-15.4 us |
| read, four processes | 4.8-5.8 us | 20.8-23.0 us |
| write, one process | 1.17-1.58 ms | 1.36-1.41 ms |
| write, four processes | 3.5-5.3 ms | 6.0-6.5 ms |
| walk of 500 entries | 70-150 us | 110-230 us |

Writes cost the sync of the commit in both. A test runs four processes
writing to one file while the test process has it open.


## `transaction.rs` split by direction

`transaction.rs` had every method a connector calls. The request side
(connection, URI, headers, body, appending the body or reading it from a
file) is in `transaction/request.rs`, the response side (status,
headers, body) in `transaction/response.rs`, and the transaction's
argument methods joined `ArgumentWriter` in `transaction/arguments.rs`.
`transaction.rs` keeps the state, the constructors, running a phase,
the body buffers both directions share, the logging phase and the
intervention. Each submodule imports what it uses. Moves only: the code
lines are the same.


## The HTTPS client on `ureq`

`utils::https_client` (`SecRemoteRules`, the HTTPS audit log writer, the
remote `@pmFromFile`/`@ipMatchFromFile` lists) used libcurl through the
`curl` crate, which needs the system library and its headers. It uses
`ureq` 3 with rustls now, and checks certificates against the platform's
trust store (`rustls-platform-verifier`), as libcurl does; a bundled list
(`webpki-roots`) would not know an organisation's own CA. What libcurl
was asked for is kept: TLS 1.2 at least (rustls has nothing older), peer
and host checks, the `ModSec-*` headers and the `ModSecurity3` user agent,
a failed download on an HTTP error status, POST with the request type (or
a form's type, as libcurl's default), no `Expect: 100-continue`, a body
of any size (`ureq` stops at 10 MB unless told otherwise), and a proxy
from the environment. One difference: `ureq` takes the first of
`ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY` that is set, whatever the
scheme, where libcurl picks by scheme.

The cargo feature is `https-client`; `curl` stays as its alias in the
engine and the C API, so that existing build commands keep working.


## Rule properties are not actions

`id`, `phase`, `rev`, `ver`, `accuracy`, `maturity` and `chain` were
seven action types of `Kind::Configuration`: they never ran, and
`Rule::new` called their `configure(&mut Rule)` to set a field. They
are one `rule::Property` now (with the name as written, `RuleProperty`),
which the parser builds in their place and `Rule::new` applies. With
them gone, an action was either a transformation or ran on a match, so
`Kind`, `Action::kind` and `Action::configure` are gone too:
`RuleAction::is_transformation` tells the two apart.
`SecDefaultAction` takes the `phase` property and refuses the others,
and `SecRuleUpdateActionById` refuses all of them, with the messages as
before (the parser checks them now, where the update list was checked).
`capture` and `multiMatch` stay actions: the two directives accept them
(they have no effect there), and making them properties would refuse
configurations that load today.


## One load builds a `RulesSet`

The parser's `Driver` held the same two parts as `RulesSet`
(`RulesSetProperties` and `RulesSetPhases`), and a rule set merged a
driver through `merge_driver`, a rule set through `merge`, both through
`merge_parts`. A `Driver` holds a `RulesSet` now (`rules`), next to what
only parsing needs (the file names, the last rule for `chain`, the
phases that have a `SecDefaultAction` already), and a successful load is
merged with `RulesSet::merge`: one way to merge.


## `lua.rs` is a module

`src/lua.rs` (909 lines) is `crates/modsecurity/src/lua/`: `engine.rs` compiles a script
once and runs it in a fresh Lua state; `api.rs` has the `m.*` functions;
`lauxlib.rs` reproduces what Lua's C API does for them (the argument
checks and their messages, `lua_tostring`, `lua_type`); `disabled.rs` is
the engine of a build without the `lua` feature; the tests are in
`tests.rs`. Moves only.


## Settings declared with typed helpers

The table of setting directives (`parser/settings.rs`, `directive`) was
one closure per directive, 324 lines. A choice of words was written
twice: the words accepted, then an `if`/`else if` chain mapping them to
values whose last branch took everything else, so the two lists could
drift apart unnoticed. It is declared with helpers now: `choice` (each
word with the value it stands for), `on_off`, `limit` (a number, with
the directive's name in its error), `mode` (an octal file mode), `text`
and `only_off`; the directives with logic of their own keep a closure.
`Effect::Apply` is a boxed closure, so that a helper can carry its
table. Compared with the previous table on 70 directives x 33 values
(every setting and error message): identical.


## `RunTimeString`: `expand` and `text`

A string with macros had five ways to be read: `evaluate_rule(t, rule)`,
`evaluate(t)`, `evaluate_cow(t)`, `evaluate_static()` and
`evaluate_static_string()`, the transaction an `Option` throughout. Two
things are asked of it: the string in a transaction, and the string by
itself (a tag as written, a configuration value). They are
`expand(&Transaction, Option<&Rule>)` and `text()`, both a `Cow`, which
borrows a string without macros. The `SecRule` debug line that shows a
parameter with macros builds its text once.


## The server id is `server_id()`

`unique_id.rs` had a unit struct, `UniqueId`, used as a namespace for
`UniqueId::unique_id()` (a C++ singleton's shape). Its value is the
machine's identifier, the `server_id` of the JSON audit log, easily
taken for the `UNIQUE_ID` of a transaction. It is `server_id::server_id()`
now, with its two helpers private.


## One name per variable

A `Variable` kept three strings: the name (`foo`), the collection
(`ARGS`) and the full name (`ARGS:foo`), the third made of the other
two, all three copied again by `!` and `&`. It keeps the full name and
the length of its collection part; `name()` and `collection_name()` are
slices of it. Compared with the previous split on 200,000 generated
names (`:`, `.`, case, multi-byte characters): identical.



## Decoders without C-style indices

Four transformations walked their input as their C originals did. Each
was rewritten and compared with the previous code on every string over
a small alphabet up to a length, plus millions of random ones; the
outputs are identical.

- `base64.rs` (`t:base64Decode`): the strict decoder made two passes
  (validate and count, then decode) with a cursor and flags. It reads
  the input once, line by line, and decodes as it goes. 14 million inputs
  (alphabet `Az0+/= \r\n-` to 7 bytes, every byte at every position of
  a valid input).
- `html_entity_decode.rs` and `js_decode.rs`: each was a loop with read
  and write cursors, labelled breaks (HTML) and a count of bytes to copy.
  The loop is now `in_place::decode`, shared; each decoder only says
  which escape starts at a position, what it decodes to and how long it
  is (`entity`, `escape`). 113 million inputs for HTML (entities,
  numbers, names), 42 million for JavaScript, and every byte after each
  escape prefix.
- `normalise_path.rs` (`t:normalisePath`, `t:normalisePathWin`): signed
  indices (the write position went below 0) and `done`, `normalize` and
  `skip_copy` flags. It uses `usize` positions and plain control flow,
  and its documentation names the cases it decides as it does (a
  segment `a..` is a back reference; in a run of three backslashes the
  last one stays; `/a/..` becomes empty). Every path over `/`, `\`, `.`
  and a letter up to 12 bytes, in both modes, plus random ones: 25
  million inputs per mode.


## `ctl:` is one action

The `ctl:` options were twelve action types in `src/actions/ctl/`, each a
variant of `RuleAction`. The parser checked an option's value
(`ctl_action` in `crates/modsecurity/src/actions/seclang.rs`), then each type parsed the
payload again: `auditLogParts` by fixed byte offsets (the sign at 14,
the length of `auditLogParts=`), the removals by splitting on `=` again,
with errors that the first check made unreachable. Now `ctl::parse`
reads the option once into a `Change` (`RuleEngine`, `AuditLogParts`,
`RemoveTargetById`, ...), and one `Ctl` action applies it; `RuleAction`
has one `Ctl` variant. The debug log keeps its names: `ctl` for
`ruleEngine`, `auditEngine` and `parseXmlIntoArgs`, the name as written
for the others, as in C++. Every option name (in three cases) with 52
values, plain, quoted and without a value, as `ctl` and `CTL` (11,232
actions), built and run with the old code and the new: the same names,
the same changes to the transaction, the same debug log lines and the
same errors.


## Transformations are not actions

The parser builds a transformation (`t:...`) apart from the other
actions, but `SecDefaultAction` and `SecRuleUpdateActionById` wrapped
them back into a `RuleAction::Transformation`, stored them with the
actions, and the plan filtered them out again (`is_transformation`,
`as_transformation`); `Rule::new` also took them from either list. Now:

- a phase's `SecDefaultAction` is a `PhaseDefaults { transformations,
  actions }`, sorted when it is parsed;
- `SecRuleUpdateActionById` fills `update_transformations_by_id` and
  `update_actions_by_id`. They were `action_pre_update_target_by_id` and
  `action_pos_update_target_by_id`, C++ names that said "target" for
  actions;
- `RuleAction` has no transformation variant, and `Rule::new` takes its
  properties, actions and transformations as three lists.

The plan of every rule of CRS (paranoia level 4) and of every regression
test's configuration, with the old code and the new: identical
(transformation path, targets, default, block and update actions, and
the rule).


## One operator table

The operators had two tables in `modsecurity-operators`: `seclang.rs`
mapped a SecLang name to the name to build it by, and `instantiate`
matched that name again to build it, with a test to keep the two in
step. An operator the library does not support was `name: ""` with
`not_supported: Some(..)`, and the engine decided by name:
`op.name == "geoLookup"` (MaxMind), `op.name.starts_with("rx")` (the
parameter kept as written). Now one table of `OperatorSpec`s has, for
each operator, its names, whether it takes a parameter, whether that is
a regular expression, why this build cannot run it (`@geoLookup` without
MaxMind) and how to build it; `seclang_operator` gives
`Supported(&OperatorSpec)` or `NotSupported(name)`, and `instantiate`
builds from the same table (and `noMatch`, which only the unit suite
uses). `@rsub`, `@gsbLookup` and `@validateHash` had operator types that
nothing could build (SecLang refuses them as not yet supported): they
are gone. So is `@pmf` named `PmFromF` when built by name: SecLang built
it as `pmFromFile`, and nothing built it by that name.

Every operator name (in three cases, the unsupported and unknown ones
too) with nine parameters, in rules and built by name, with and without
the default features, with the old code and the new: the same rules and
errors; built by name, the same operators except the three removed and
`pmf`.


## One collection over LMDB or redb

The LMDB and redb backends implemented `Collection` twice, almost line
for line: expiry, values, key exclusions, regular expressions and the
order of the results were the same code in both, and only reading and
writing the file differed. A `Store` trait
(`modsecurity-collections/src/backend/stored.rs`) now has what differs:
`get`, `replace`, `delete` and `walk`, each in one transaction, with the
backend's own error texts. `Stored<S: Store>` implements `Collection`
once; `Lmdb` and `Redb` are `Stored<LmdbStore>` and `Stored<RedbStore>`
(static dispatch, as before). The old and new backends, side by side in
one file, gave the same results on 40 random sequences of 300 operations
(store, expire, delete, add, look up one key, every key, by regex) for
each backend.


## The response body types, decided once

Whether a response body is kept and inspected depends on
`SecResponseBodyMimeType` and `SecResponseBodyMimeTypesClear`, and two
places decided it with conditions of their own:
`process_response_body` skipped the phase when the content type was not
listed and the list was set; `append_response_body` dropped the body
when it was not listed and the list was not empty. Each lowercased the
content type into a new `String` on every call, so every appended piece
allocated twice. `Transaction::response_type` now says once what the
types say of the response (no directive, listed, not listed, cleared),
without allocating, and both places read their decision from it: a
cleared list still keeps the body (for the audit log) and inspects none,
as in C++. A test pins what each case keeps and inspects, and passes
with the old code too.


## A `Regex` is a compiled pattern

`modsecurity_native::regex::Regex` could hold a pattern PCRE2 had
refused: `new`, `new_case` and `with_options` gave a regex with a null
code pointer that never matched, so every search checked `has_error()`
first, and `search_one_match` and `search_global` kept an error for it.
Only tests and the test harnesses used those constructors. Now
`Regex::compile` is the only way to one (`Regex::new` is its fallible
shorthand), the code is a `NonNull`, and the searches have no invalid
case. The options are named (`Case::Insensitive`, `Lines::EndOnly`)
instead of two booleans, the JIT flag is a `bool` instead of PCRE2's
return code, and `SecPcreMatchLimit` reaches PCRE2 as an
`Option<NonZeroU32>` (unset and 0 alike: PCRE2's own) instead of being
widened to `u64` and narrowed back.


## The nginx connector: its state as types

- `process_intervention` answered with an integer: a status (> 0), 0
  for nothing, -1 when the headers were already sent, which one caller
  decoded by hand. It answers with an `Intervention` (`None`,
  `Status(rc)`, `HeadersSent`).
- The request body was three flags of the context (`body_requested`,
  `waiting_more_body`, `request_body_processed`), which admitted states
  that never happen. It is a `RequestBody` (`NotRequested`, `Read`,
  `Reading`, `Inspected`), with the transitions of the flags.
- The access handler set `intervention_triggered` in three copies of
  the same block; `Ctx::triggered` does it.
- The filters ended requests with `unsafe` calls naming the module;
  `context::finalize_from_filter` does it once, safely.
- The getters of `nginx.rs` (`unparsed_uri`, `method_name`,
  `client_addr`, `host_name`, `http_version`, `server_header`,
  `content_type`) copied into a `Vec`, and every request header was
  copied on its way to ModSecurity; they borrow the request's memory.
- Gone: seven unused version constants, the unused `pool` of the main
  and location configurations, a parameter `add_header` ignored, and
  `ngx_str_to_bytes`, whose `None` every caller turned into empty.


## C API strings come from `malloc`

The C API handed strings to C callers two ways: the interventions and
the response body were `malloc`ed copies cut at the first NUL
(`intervention::strdup`), the load errors were Rust `CString`s with the
NUL bytes removed, released by `msc_rules_error_cleanup` with
`CString::from_raw`. The C++ library makes the error with `strdup` and
releases it with `free`, and a C caller may do the same: with Rust's
allocator that was only right while it happened to be `malloc` (a
`libmodsecurity.a` in a program with its own global allocator broke it).
`cstr.rs` now has the C strings of the crate: `strdup` (malloc, cut at a
NUL) for every string handed out, the error included (its NUL bytes
still removed first), `msc_rules_error_cleanup` calls `free`, one
`bytes` reads the strings callers pass (it was written twice), and the
log callback's line is made in one allocation instead of two.


## More decoders on the shared loop

`in_place::decode` (see "Decoders without C-style indices") now has a
variant for escapes that decode to nothing (`decode_or_drop`), and takes
an `FnMut` (to count). On it: `t:escapeSeqDecode`, `t:urlDecodeUni`,
`t:cssDecode`, `t:removeCommentsChar` and the URL decoder of the
arguments and of multipart (`urldecode_nonstrict_inplace_ext`, which
counts the invalid escapes); `uri_decode` is that decoder on a copy.
Each says which escape starts at a position, with slice patterns instead
of index arithmetic (`removeCommentsChar` had six `s + 1 < e && ...`
chains). Compared with the old code on every string up to 7 to 9 bytes
over a small alphabet of each decoder, plus 2 million random ones: 41
million inputs for `escapeSeqDecode`, 50 million for `cssDecode` and for
`urlDecodeUni` (without and with a unicode map), 155 million for
`removeCommentsChar`, 8.7 million for the URL decoder each way, with its
count of invalid escapes: identical.


## Small cleanups

- `@eq`, `@gt`, `@ge`, `@lt` and `@le` were five structs differing by one
  comparison: one `Compare` with a `Comparison` (`@eq` still shows its
  parameter unexpanded in the match message, as in C++).
- `@verifySSN`, `@verifyCPF` and `@verifySVNR` were three copies of one
  operator with a different check: one `VerifyNumber` with a `Kind`; the
  checks are free functions of their modules, unchanged.
- `MatchContext` wrote each method twice: once as its own, once to
  forward the `Context` method to it. It implements `Context` directly.
- A plan `Step` held an `Arc<Entry>` whatever the entry was, and the
  phase walker skipped a step whose entry was not of the kind it
  expected. A marker step holds the marker's name; a rule step a
  `RuleEntry`, which only a rule makes.
- `initcol`: the grammar parses the collection name, and the syntax
  tree now gives it (`ActionKind::InitCol { name, collection, value }`)
  instead of the text the engine split again, with two errors the
  grammar made impossible.
- The unit suite passed when its runner exited with 11 failures in a
  file whose summary line was not green. The runner knows which tests
  are expected to fail (the `phpArgsNames` tests that expect a change:
  the transformation does not exist in libmodsecurity) and exits with
  the number of other results; `crates/modsecurity/tests/suites.rs` asks for 0.
- `modsec-rules-check` read its arguments as UTF-8 (invalid bytes
  replaced): a Latin-1 file name or rule was another one. It reads them
  as bytes, like the engine and the C API.


## JSON argument names from a running path

The JSON body processor named each value after its path, and built that
name again for every value: the name of every open container, its
`.array_<n>`, each `n` formatted again, `json` and `empty-key` allocated
each time. The containers keep their part of the name in one buffer now:
opening one appends its part, closing it truncates the buffer, the next
element of an array rewrites only that array's number, and a value in an
object appends its key for the time of the callback. Compared with the
previous code on 300,000 random documents (nested up to six deep, empty,
dotted and other keys, truncated and corrupted, small depth limits,
callbacks that stop the parse) and the documents past the allowance of
names: the same arguments, in the same order, and the same results.
Parsing a flat array of 200,000 numbers takes 61% less time, five arrays
deep 84% less.



## Lookups in constant time, whatever the keys

Two structures that a request fills cost the square of their size.

- **The multimap** (`ARGS` & co., `TX`, the in-memory collections) found
  a key the way libstdc++ does, by walking the key's bucket, and its
  hash, which decides the order, is the sum of the key's bytes: keys
  that are permutations of each other, or numbered keys, fall into a few
  buckets. A urlencoded body of 40,000 permuted names (520 KB) took
  18.5 s to parse, with no rules, and 40,000 numbered names 3.2 s. The
  buckets still place the elements, so the order is the same, but the
  first insertion that walks more than 8 elements of a bucket builds an
  index, kept up from then on: a `hashbrown::HashTable` of the first
  element of each key, with a SipHash of the lowercased key under a key
  random for each process, and the list's links back, so that the
  element before a key's is known without a walk. The same bodies take
  63 ms and 56 ms. The index is built only then because an index from
  the start (hashing every key twice, keeping links back) cost ordinary
  requests, whose buckets are short, 3 to 8% more instructions
  (upstream 2,452,276 -> 2,639,006 per request, `corpus_pl4` 5,247,321 ->
  5,414,878). Without an index, insertions, lookups and removals run the
  previous code, plus the test for an index and a counter: about 1% more
  instructions (upstream 2,451,150 -> 2,474,940), within the noise of the
  wall clock (20 interleaved rounds: median throughput 1.009x upstream,
  1.002x `corpus_pl1`, with master against itself 0.996x and 0.969x).
- **Multipart part headers** were a list, searched for an earlier header
  of the same name on every header line (25,000 headers, 314 KB: 584 ms),
  and each folded line copied the whole value before checking its length
  (200,000 folded lines, 400 KB: 343 ms). The headers are a map by
  lowercased name, and a folded value is copied only while it is under
  the limit: 16 ms and 9 ms.

Tests: the multimap keeps matching the libstdc++ fixtures, and a test of
colliding keys (permutations, case variants, trailing NULs, non-ASCII
bytes) checks after every insertion, removal and clear that the links
back, the index and the lookups agree with the list. The multipart test
of header names in any case, duplicates, folding and an over-long folded
header passes on the previous parser too.


## Cleanups after the second survey

Each is its own commit, without a change of behavior (the differential
is identical, the CRS suite passes):

- `Rule::contains_msg` and `Rule::as_rule_script` had no callers; the
  driver's `add_sec_action` and `add_sec_rule_script` were one function
  returning a `bool` that was always `true`: `add_rule`.
- `exclusions()` in the parser built three lists and reversed twice: one
  partition.
- The split at a delimiter as `std::getline` does it was written four
  times, one returning a `Vec<Vec<u8>>` for every Cookie header:
  `getline_split` returns slices, and `split` is built on it. The Cookie
  header is parsed on slices (a key's leading whitespace was removed one
  byte at a time from a copy). Compared with the previous code on every
  string of up to 6 bytes and on 200,000 random Cookie headers.
- A match message, the "Target value" debug line and libinjection's
  debug input escaped a whole value before keeping its first 100 or 80
  bytes: `to_hex_limited` escapes only what is kept (equal to `limit_to`
  of `to_hex_if_needed` on every value of up to 6 bytes, at every limit).
- `@validateUrlEncoding` made a lossy copy of each value for debug
  messages that are formatted only when logged; the JSON processor
  allocated a buffer per object key; `t:utf8toUnicode` formatted a
  `String` per character.
- Every transaction allocated the XML parser state; it is made when an
  XML body is parsed.
- `RulesSet::merge` takes the rule set it merges by shared reference.
- `modsecurity-seclang` had two public `Value` types: `value::read`
  returns a `ReadValue`.
- The serial and parallel audit log writers each chose the format:
  `format::entry`.
- `ArgumentWriter` is a `DebugSink` and logs with `ms_dbg!`.

Instructions per request (callgrind, before -> after): upstream
2,474,975 -> 2,469,060 (-0.24%), `corpus_pl1` 3,191,702 -> 3,177,773 to
3,189,455, `corpus_pl4` 5,280,142 to 5,297,019 -> 5,283,571 to 5,283,708;
rule load +0.12%. A first version of `to_hex_limited` called a helper per
byte that was not inlined: `corpus_pl4` +1.2%, as `to_hex_if_needed`
runs for the key of every match; the loop is in one function again.


## Design items after the second survey

- **nginx formats a rule message only when the error log keeps it.** The
  module's server log callback took the text of each message, which the
  engine formatted for every matching rule that logs, and nginx dropped it
  below `info` (the default level is `error`). The callback takes the
  message (`LogProperties::RULE_MESSAGE`) and formats it only when the
  request's log keeps `info`. nginx with CRS PL1 and `error_log warn`, a
  blocked SQLi GET: 1,535,400 -> 1,447,550 instructions per request
  (-5.7%).
- **The HTTPS audit log writer keeps its connection.** Each entry made a
  new `ureq` agent (loading the platform's trust store) and a new TLS
  connection. `HttpsAgent` holds them; the writer makes one when it is
  opened, before nginx forks, and it opens nothing until the first entry.
- **`RunTimeString::expand(t)` and `expand_in_rule(t, rule)`.** `expand`
  took an optional rule that only `setvar` passed, and that counted only
  for a `SecRule`: the two functions say so.

Looked at and left (see PLAN.md for the questions they raise): the copies
of the request and response bodies (`REQUEST_BODY`, `FULL_REQUEST`,
`RESPONSE_BODY`) cost no measurable time, and only `FULL_REQUEST`, which
CRS does not read, could be built when read without copying the body for
each rule that reads it; `capture` and `multiMatch` given by
`SecRuleUpdateActionById` or `SecDefaultAction` stay without effect.

## The sanitize actions

`sanitiseArg`, `sanitiseMatched`, `sanitiseMatchedBytes`,
`sanitiseRequestHeader` and `sanitiseResponseHeader` (ModSecurity v2; C++
v3 refused them) hide values in the logs. MIGRATION.md has what they do
and where they differ from v2; this is how.

- **Nothing in the transaction changes.** The actions (`actions::sanitize`)
  record marks in `Outcome::sanitize` (`transaction::sanitize::Sanitize`):
  a place (argument, request or response header, cookie), a name, and an
  extent (all of the value, or matched bytes with what to keep). Rules
  keep seeing every value.
- **The logs ask the transaction for what they write.**
  `Transaction::logged_uri`, `logged_request_header`,
  `logged_response_header`, `logged_request_body` and `logged_text` (for
  the parts of a rule message) return the text borrowed when nothing is
  hidden, which is what a transaction without a mark always gets.
- **Each text is read again as the engine read it.** The query string and
  a URL-encoded body are split with `SecArgumentSeparator` and their names
  decoded (`argument_separator` is shared with the argument parser); a
  `Cookie` header is split as `add_request_header` splits it (both
  compared with the engine's own `ARGS` and `REQUEST_COOKIES` on
  generated input). A JSON body is parsed again with the place of each
  value (`Json::parse_with_spans`, from the parser's `value_at`). A
  multipart value is at the offset the parser reported, relative to
  `ParsedBody::Multipart { base }`; the offsets of the other variables
  are those of C++ (decoded lengths), not places in the text, so nothing
  else uses them. An XML value, and a multipart value not at its place,
  is hidden wherever it is.
- **Matched bytes.** Operators report where they matched
  (`Context::offset`, the `o<offset>,<length>` of the reference).
  `MatchContext::offset` also keeps the place while a rule of a chain with
  `sanitizeMatchedBytes` runs (`EvalState::match_ranges`; the plan works
  out `Link::keeps_matched_bytes` for the whole chain, with
  `SecDefaultAction` and `SecRuleUpdateActionById`), and `sec_rule` keeps
  the bytes of each match (`EvalState::matched_bytes`). Other rules only
  test the flag of their link. `@verifyCC` now reports where it matched,
  as the rest of the `@verify*` family did.

Cost (callgrind, instructions per request, master -> branch): upstream
2,456,277 -> 2,460,855 (+0.19%), corpus PL4 5,233,069 -> 5,244,665
(+0.22%), corpus PL1 within the run-to-run spread (3,158,135 /
3,170,427 -> 3,163,767 / 3,163,094); rule load (PL4) +0.08%.


## Stored collections sweep their file

The LMDB and redb files kept every record until a reader met it expired:
with `initcol:ip=%{REMOTE_ADDR}` and `expirevar`, a client seen once
stayed for good, and LMDB's file filled up. A walk that met expired
records also deleted them one write transaction each.

`Store` has one more operation, `delete_where(prefix, doomed)`: delete,
in one write transaction, the records under a key prefix whose data the
test accepts (LMDB reads the pairs with a cursor, then deletes them;
redb uses `retain_in` over the prefix's range). `Stored` uses it twice:

- a sweep of the whole file for expired records, run by a write when
  this process has not swept for five minutes; a write that fails because
  the file is full (`StorageError::full`, LMDB's `MDB_MAP_FULL`) sweeps
  when the last sweep is ten seconds old or more, and writes again if the
  sweep deleted something;
- a walk that met expired records deletes those of its prefix in one
  transaction.

The schedule belongs to the file (`Store::sweeps`, one per backend for
the process), so that the five collections sharing it do not sweep five
times. Each process sweeps on its own schedule; the first write of a
process sweeps, which cleans the file after a restart. A sweep holds the
write lock for one scan of the file (nginx workers' writes wait for it);
one a few minutes per worker is the cost. Rules see no difference:
expired records were already invisible.


## The in-memory collections on a sorted map

`InMemoryPerProcess` (the persistent collections of a build without LMDB
or redb) kept its entries in `UnorderedMultimap`, the container that
reproduces libstdc++'s iteration order with a case-insensitive hash and
equality. Neither property helped it: it never holds two entries for a
key (`store_or_update_first` updates the first), its order showed only
in which order `IP:/regex/` reports values, and ignoring case in the
whole key merged records that differ in case. It is now a
`BTreeMap<Vec<u8>, CollectionData>` with exact keys: the case rule is
`compartment_key`'s (names lower case, compartments as given), the
values of a compartment come in the order of LMDB's and redb's files
(reverse key order), and a compartment's names are a range of the map
instead of a scan of all of it. The sweep and the deletion of expired
entries by readers are unchanged. The test that compared `TX` with this
backend went with it: they no longer share a container.


## libinjection's byte sets as tables

The SQL tokenizer ends a word or a variable name at a byte of a set
(`WORD_END`, `VARIABLE_END`), and tested each byte with
`<[u8]>::contains` on the list of the set. That search reads the list a
byte at a time up to an address aligned to eight, then eight at a time,
so its cost depended on where the linker put the list: an unrelated
change to the library moved it, and the instructions of a request moved
with it, by up to 0.4% upstream (`Tokenizer::word` cost 1.42M or 2.30M
instructions in the profile of the same requests, with the same code and
the same inputs). Benchmarks of unrelated changes showed it as their
cost. The sets are now `[bool; 256]` tables built at compile time from
the same lists (a test checks that they are the lists): one load per
byte. `Tokenizer::word` costs 359K instructions in that profile, in
every build, and a request about 0.4% (upstream) to 0.6% (PL1) less.
The variance left in the counts comes from the allocator (where earlier
allocations left the heap) and from real changes in what the compiler
inlines.


## Operators do not report what they matched twice

`Context::matched` fed a list in the transaction (`EvalState::matched`)
that nothing read: `capture` goes through `Context::set_capture`, and the
position of a match through `Context::offset`. The method, the list and
the copy of the matched bytes each operator made for it are gone.


## Lua's lookup of a variable by name is in `lua::lookup`

`m.getvar` and `m.getvars` find a variable by its name with rules of their
own. That lookup was in `variables/variable.rs` as
`string_match_resolve` / `string_match_resolve_multi`: an `if` chain over
TX and the five persistent collections written twice (with and without a
key), behind eight `#[cfg(feature = "lua")]`. It is `lua::lookup` now
(`first_value`, `values`), and the collections are found with
`Persistent::parse`, like everywhere else.


## Upload files are made by `tempfile`

`modsecurity_native::posix::mkstemp` (an unsafe call and a descriptor
turned into a `File`) is gone: `MultipartPartTmpFile` creates its file
with `tempfile::Builder` (the same name shape, `<prefix>-file-` and six
random characters, mode 0600) and keeps it, since `release` decides
whether the file is deleted. Its `created` and `released` flags are one
`on_disk` flag. `wordexp` stays hand-declared: the `libc` crate does not
have it.


## Typed arguments in the operator and regex interfaces

`Context::set_capture` takes the group as a number (it took its decimal
text, which `@rx` formatted and the other operators wrote as `b"0"`), and
`Context::regex_search_error` takes the `MatchError` (it took a `bool`
for "the match limit"). In `modsecurity_native::regex`, `SMatchCapture`
is `Capture`, `Regex::pattern` is a method, and the match context has one
constructor. `KeyExclusions` keeps its list private; `to_omit` is
`excludes`.


## No test hooks in the operators and transformations

`@detectSQLi` and `@detectXSS` hold their detector (`with_detector`), so
the unit suite's forced parser errors need no thread-local override in
the detection path. `Transformation::from_name_prefix`, its second name
table and the `Identity` variant existed for the unit runner and for
Lua's `m.getvar`; both use `Transformation::from_name` now (the engine's
`actions::Transformation::named`), and the runner maps the suite's
`cmd_line` itself.


## The operators crate exports its interface, not its modules

`modsecurity-operators` had 34 public modules, one per operator, with
their helpers (`Rbl::map_ip_to_address`, `VerifyCC::luhn_verify`, ...)
public through them. The engine builds operators with `instantiate` and
uses them through the `Operator` and `Context` traits, so the modules are
private; `geo_lookup` (the database type), `libinjection_adapter` and the
two detector operators (built with another detector by the unit runner)
stay public. `Multipart::no_files_length()` replaces a public field, and
`CollectionData` is private to the collection backends.


## Small items of the design review (E18)

- `Rule`: its fields are private (`file_name()`, `line_number()`, `id()`,
  `metadata()`, `kind()`); the chain is read with `has_chain_action()`,
  `next_in_chain()`, `continues_chain()` and built with `chain_to(next)`;
  `Chain` is private. `has_tag` / `contains_tag` are `has_tag_as_written`
  / `has_expanded_tag`. A rule with `chain` and no next rule stays
  representable (the parser's state between two rules of a chain).
- `RuleMessage::new` is the struct literal; `reset(bool)` is
  `start_next_match()`; `details` is a method.
- `RulesExceptions`: the tables are private; a directive is recorded with
  `remove_by_id` / `_by_msg` / `_by_tag`, `update_targets_by_id` /
  `_by_msg` / `_by_tag`, `update_actions_by_id`, and read with
  `removes_id`, `removed_msgs`, `removed_tags`, `target_updates_by_*`,
  `added_actions`, `added_transformations`. The targets of one directive
  share one `Arc<str>`.
- Parser: `setvar` returns `Res<ParsedAction>`; `param` and
  `run_time_string` share `string_of`; `RuleOperator::new` takes
  `negated`.
- Names: `Phases` is `Phase`; the settings have no `sec_` prefix
  (`rule_engine`, `request_body_access`, `response_body_access`,
  `xml_external_entity`, `parse_xml_into_args`, `argument_separator`,
  `web_app_id`); `rules_set_phases: RulesSetPhases` is `by_phase:
  RulesByPhase`; `Outcome::rules_messages` is `rule_messages`;
  `creation_time_stamp` is `cpu_time_at_creation`; `SetENV` / `SetRSC` /
  `SetSID` / `SetUID` / `XmlNS` are `SetEnv` / `SetRsc` / `SetSid` /
  `SetUid` / `XmlNs`. Earlier sections of this file use the old names.
- `EvalScratch` and `EvalState::scratch` are private to `eval`.

None of these is in the public API or the C API; no behavior, log text or
error message changes.


## Variables: one selector, and a write target for `setvar`

`setvar` kept a `Variable` built with a `Dynamic` selector only to ask it
for a `WriteTarget`; it holds `set_var::Collection` (TX or a persistent
collection) and the key's macro string, and the dynamic selector,
`WriteTarget` and `Variable::write_target` are gone. The keys of a
variable are one `Selector { All, Key, Regex }` for the multi valued
variables, `RULE`, TX and the persistent collections (`CollectionKey`,
whose `Key` held no key, is gone). `Variable::new(collection, name,
source)` takes the two parts of the name; callers no longer format
`"COLLECTION:name"` for it to split again, and `new_variable` builds its
cases with two helpers (`plain`, `keyed`).


## The plan is folded at load time

(`docs/load-time-specialization.md` has the design, its corrections and
the measurements.)

`rules_set::analysis` walks a compiled `Plan` with what is known of the
TX collection and says of each rule whether it always matches, never
matches, is never evaluated, or depends on the transaction. `Plan` keeps,
next to the steps of each phase, its folded steps: a rule that never
matches or is never evaluated is left out, and a rule that always matches
is a `Step::Assign` (its TX writes with their values, its `skipAfter`
marker, its `skip` count in folded steps, and whether it has `pass`).
`eval::phase::run` has one gate (skip to a marker, `skip`, `allow`,
`ctl:ruleRemoveByTag/ById`) and two kinds of step that pass it: a rule is
evaluated; an assignment applies its writes, sets the skip and, with
`pass` and the rule engine On, drops a pending intervention (the code of
the `pass` action).

Outputs do not change (interventions, rule messages, server log, audit
log, TX). The debug log would lack the lines of folded rules, so a rule
set is folded only without a debug log or with a level below 4. A phase
with an evaluated `skip:N` rule is not folded. A transaction follows the
folded steps of a phase only while it evaluated the phases in order, each
once, and no intervention is pending when the phase starts
(`Transaction::evaluate_phase`); otherwise it follows all the steps.

OWASP CRS 4.8: 300 of 593 steps at paranoia level 1, 400 of 594 at level
4; 30% (upstream), 24% (corpus, level 1) and 16% (corpus, level 4) more
transactions per second than the parent commit. Compiling the plan of CRS
takes 11 to 15 ms instead of 0.25 ms, once per rule set:
`RulesSet::prepare` does it when a server has its rules complete (the
nginx connector and `msc_rules_merge` after a merge, the tower layer when
it is made), and the first transaction otherwise.

`modsec-rules-check --analyze` prints the analysis as a linter: rules
that never run, TX keys read and never written, missing markers, open
chains. `modsecurity::internal::{Folding, set_folding, plan_is_folded}`
are for the test tools. The tests compare both plans on generated rule
sets (`GENERATED_SEEDS=first..last` for more) and on CRS (`CRS_DIR`), and
the upstream regression suite runs a second time with folding forced
(`REGRESSION_FOLDING=always`).


## ssdeep in Rust

`@fuzzyHash` called libfuzzy (ssdeep 2.14's C library) for two functions,
`fuzzy_hash_buf` and `fuzzy_compare`. They are now Rust
(`modsecurity-operators/src/ssdeep.rs`), written from the published
description of the algorithm (Kornblum, DFRWS 2006, and ssdeep's
documentation), not from ssdeep's GPL sources: where the description
leaves a detail open, libfuzzy's behaviour was found by comparing outputs
(which pieces count toward halving the block size, how loosely a hash is
read: a block size read as `strtoul` reads it, digests not checked,
block sizes compared before the digests are read). ffuzzy, the Rust
ssdeep of libfuzzy's author, was considered and left out for its
GPL-2.0-or-later licence, which would make the library and the nginx
module GPL.

The module's tests compare it with libfuzzy (through
`modsecurity_native::testing`, the `libfuzzy` feature, which only the
`compare-libfuzzy` feature of the operators enables, so that the tests
need libfuzzy only when asked to; `--all-features` does): the hashes of values of every length to 2000 bytes and of
generated values to 400 KB, the scores of similar, re-sized and unrelated
values and of hash file lines (`hash,"file"`, `\r`), and the answers to
40,000 generated malformed hashes. A wider run of the same comparison
(six seeds, 1.4 million comparisons, 90,000 hashes) found no difference.

Speed against libfuzzy (release, one core): a hash of 256 bytes takes
0.6 times its time, of 4 KB 1.1, of 64 KB 1.1 to 1.3 (two block sizes
are made in one pass; the boundary test is a multiply and a bit count
instead of a division); a comparison of similar hashes 0.7, of unrelated
ones 0.15 (the edit distance is the bit-parallel longest common
subsequence of digests of at most 64 bytes).

The engine and the nginx module no longer link libfuzzy, the native
crate has no `ssdeep` module, and the image does not install it. The
`ssdeep` feature remains: it builds `@fuzzyHash`, and needs no C library.


## Transformations that cannot change a value do not run

Most transformations of a rule give most values back unchanged
(`t:htmlEntityDecode` on a value without `&`). `Classes::of` reads a
value once for the kinds of bytes it has, and
`Transformation::leaves_unchanged(classes)` says which transformations
would give it back as it is; `RuleRun::transform` runs the others only,
and reads the value again after one that ran, when another follows.
Nothing is kept from one value to the next. The transformations that
give another value for nearly every value always run (`length`, `md5`,
`sha1`, the base64 and hexadecimal ones, the parity ones, `urlEncode`).

A wrong answer would hide a decoding step from a rule, so the test of
`classes.rs` applies every transformation to generated values (every
value of one and two bytes; three and four bytes over the bytes the
transformations look for; 200,000 longer ones made of pieces they
decode) and checks that every value said to be left unchanged is. Sets
weakened on purpose fail it.

The library against its parent, five interleaved rounds, median
transactions per second: upstream 6729 -> 7644 (+13.6%), corpus at
paranoia level 1 5251 -> 6095 (+16.1%), at level 4 2877 -> 3195 (+11.0%);
the control (the parent again) is within 0.5%. Outputs, debug log and
audit logs of the differential corpus are those of the parent.


## A subject too short to match is not searched

`Regex` keeps `PCRE2_INFO_MINLENGTH`, PCRE2's lower bound of the length
of a match of the pattern, and its searches (`search_one_match`,
`search_global`, `find_at`, `is_match`) answer "no match" for a subject
with fewer bytes without calling PCRE2. PCRE2 makes the same check when
it is called; what is saved is the call and what is set up for it (the
subject, the per-thread match data, the match limit). On a benign
request at paranoia level 1, a third of the `@rx` evaluations are of
such a value.

The library against its parent, five interleaved rounds, median
transactions per second: upstream 7498 -> 7973 (+6.3%, the control
+2.0%), corpus at level 1 6099 -> 6572 (+7.7%), at level 4 3201 -> 3420
(+6.9%), the control within 0.2% on both. The 99th percentile of the
corpus goes from 2.78 to 2.30 ms (level 1) and from 5.12 to 4.37 ms
(level 4).


## The engine is a crate of the workspace like the others

The engine was the package of the root `Cargo.toml`, with its code in
`src/` at the top of the repository, next to a `crates/` directory with
everything else. It is `crates/modsecurity` now, and the root
`Cargo.toml` only describes the workspace (members, shared package
fields, build profiles).

The programs of the engine's package are where cargo looks for them, so
the manifest no longer lists them: `src/bin/regression_tests.rs`,
`src/bin/unit_tests.rs` (with `src/bin/common/`) and
`src/bin/modsec-rules-check.rs`, from `test/regression`, `test/unit`,
`test/common` and `tools/rules-check`; `tests/suites.rs` from
`test/suites.rs`. The test cases and the scripts stay in `test/` at the
top, as do `unicode.mapping` and `modsecurity.conf-recommended`.

Nothing changes for who builds: package names, features and the
commands (`cargo test`, `cargo build --release -p modsecurity-capi`,
`-p modsecurity-nginx`) are the same. A crate that depends on the
engine by path points to `crates/modsecurity`. Unit tests run with the
package directory as working directory, so the tests that named a file
under `test/` relative to the repository name it from
`CARGO_MANIFEST_DIR`.


## A plain value is not given to a rule that cannot match one

Most values of a request are plain: ASCII letters and digits only (`42`,
`en`, a session id). Most rules that look for an attack need a byte that
is not: a quote, a bracket, a space. Each of them still transformed
every value and called its operator on it, and with a rule set like the
OWASP CRS that is most of the work of a benign request.

When a rule is loaded, its operator now says whether it can match a
plain value at all (`Operator::never_matches_plain`):

- `@rx` reads its expression with `regex-syntax` (PCRE2 still does the
  matching) and answers from the syntax tree, with every assertion taken
  as satisfied. An expression that `regex-syntax` does not accept, or
  reads as less than PCRE2 does (a class in a class, the set operators),
  is not decided, and neither is one with macros.
- `@pm` and `@pmFromFile` answer from their phrases: each has a byte
  that is not a letter or digit.

The plan keeps the answer for the rule (`Link::skips_plain`) when the
operator is not negated and every transformation of the rule gives a
plain value for a plain value (`Transformation::keeps_plain`: not
`t:base64Decode`, `t:sqlHexDecode`, `t:length`, ...). Such a rule skips a
plain value before its transformations: one pass over the bytes
(`Classes::is_plain`). With the debug log at level 9 nothing is skipped,
as that level has a line for every value.

Nothing a transaction shows changes. The tests compare PCRE2 with the
answer on generated expressions and on every expression of a CRS
checkout (`CRS_DIR`), with the plain strings made of the expression's
own letters and digits; and transactions with and without the skip, on
written rules and on the CRS (252 of its 715 rules skip plain values).

The library against its parent, five interleaved rounds, median
transactions per second (CRS 4.8): upstream 7947 -> 9006 (+13.3%, the
control -1.6%), corpus at paranoia level 1 6349 -> 7534 (+18.7%, the
control +1.1%), at level 4 3258 -> 3978 (+22.1%, the control +3.5%). The
99th percentile of the corpus goes from 2.32 to 1.32 ms (level 1) and
from 4.37 to 2.55 ms (level 4). Loading the rules takes 85 ms instead of
63: reading about 600 expressions a second time, once per
configuration, which a server gets back in about 1,300 requests.

## A transformation can be a Lua script

`t:lua:script.lua` (upstream issue #1238, `docs/lua-transformation.md`).
`actions::Transformation` was a name and a built-in kind with the kind
public; it is now a name and a private `Kind` (`BuiltIn` or `Lua`), and
what the engine asks of a transformation goes through it: `apply`,
`leaves_unchanged`, `keeps_plain` and `is_known_at_load` (which replaces
the comparison with `urlDecodeUni` in the load-time analysis). For a
script every answer is the careful one: it runs for every value, the rule
is given plain values, and the rule is not decided at load.

The script runs in `lua/transformation.rs`. Unlike `SecRuleScript`, whose
script gets a new Lua state for every run because it talks to one
transaction, a transformation is a function of the value, so each thread
keeps a state per script (a thread local list, keyed by the script of the
rule set; entries of rule sets that are gone leave when a script is
added). mlua's state is not `Sync`, which is why the state is per thread
and not in the rule set.

A declared form (`SecTransformation NAME delete|replace ...`) was built
first and given up (branch `sec-transformation`, not merged): on the CRS
command-injection rules, the family it was meant for, it was slower than
the regex it replaced (each rule ran a replace on every value) and lost
7 CRS tests, because the bytes it removed are also the context those
rules look for.

## nginx-sys with bindgen 0.73, in the repository

`connectors/nginx/nginx-sys` is the published `nginx-sys` 0.5.0 with its
build dependency `bindgen` at 0.73.2 instead of 0.72, given to the
workspace with `[patch.crates-io]` and excluded from it (its code is not
ours: no `cargo fmt`, and its lints are its own). bindgen 0.72 puts a bit
field that would cross a storage unit where the C compiler does not, which
nginx 1.29.3 (`in_port_t port` before the flags of `ngx_http_request_t`)
turned into 57 misplaced flags of the request, from `uri_changes` on. The
connector reads several of them and sets four, so on nginx 1.30 it read the
wrong bits and wrote into other flags. 0.73.2 agrees with the C compiler
on all 125 bit fields of the structures the connector uses, on nginx
1.28.0 and 1.30.8. ngx-rust has the update on main
(nginx/ngx-rust#338) but no release; main also changes the crate's API.
`PATCHED.md` there says what differs and when to remove the copy.

## Code quality pass (the design items of REVIEW.md)

One commit per item; none changes behavior unless it says so.

- **A Lua script is compiled or does not exist (E9).** `Lua::compile(path)`
  is the constructor (`Lua::from_script` adds the `.lua` check of `exec`
  and `@inspectFile`); `Lua::default()`, `new()` + `load()` and the
  `Script { name, lua }` wrapper with its `init()` are gone, so
  `RuleKind::SecRuleScript` holds the `Lua` and the parser builds the rule
  after the script compiled. `run` takes `Option<&[u8]>` for the argument
  of `main`, not an empty slice for "none". `InspectFile` is a parameter
  and an enum (`Script(Lua)` or `Program(path)`). Without the `lua`
  feature `Lua` is an empty enum: there is no script to run, and no code
  that pretends to.
- **One "status of a request under these rules" for the tests (E17).**
  `test_support::status_of(conf, uri)` and `status_under(&rules, uri)`
  replace the copies in six test modules. The helpers that remain differ
  in what they send (a header, a body, a connection) or in what they read.
- **Parser errors are return values (E5).** `Driver::parse_bytes`,
  `parse_file` and `add_sec_rule` return `Result<(), String>` and
  `build::Failed` carries the message; they used to return `bool` after
  pushing the text into `RulesSetProperties::parser_error`, which callers
  then copied between two rule sets by hand. A load stops at its first
  error, so "the first error writes the position header" was always true
  and is now just how the message is made (`Driver::error_at`). The text
  a rule set accumulates over its failed loads (what `msc_rules_error`
  reports) is `RulesSet::errors`, no longer a field of the settings.
- **A rule set stores `Arc<Rule>` (E8).** `Entry` is `Marker(Marker)` or
  `Rule(Arc<Rule>)` and the lists hold entries, not `Arc<Entry>`; a
  `Step` of the plan holds the `Arc<Rule>`, so `RuleEntry` and its
  `expect("made from a rule")` are gone. The per-phase arrays have one
  list per phase (they had an eighth that stayed empty, so
  `msc_rules_dump` prints one line fewer: no "Phase: 7 (0 rules)").
  `Marker::new` takes its phase. A duplicated id is found in a set of the
  load's ids, not by scanning every phase list for every rule. The driver
  still reaches the open chain through the last rule's position: holding
  the chain head outside the list until it is complete would move it
  after a `SecAction` or `SecMarker` written inside the chain.
- **Flags are set as flags, and the body limits are engine state (part of
  E13).** `SingleVariable::set_flag(bool, offset)` replaces `set(b"1", ..)`
  and `set(b"0", ..)`. "The body went past its limit" is a `bool` per
  direction in `BodyProcessing`, set with the variable in
  `set_body_over_limit`; the engine used to read it back from
  `INBOUND_DATA_ERROR` / `OUTBOUND_DATA_ERROR` by comparing with `b"1"`.
- **One type for the body processor (E3).** `transaction::BodyProcessor`
  (`UrlEncoded`, `Multipart`, `Json`, `Xml`, with `name()` for
  `REQBODY_PROCESSOR`) replaces `RequestBodyType`, `RequestBodyProcessor`,
  `ctl::BodyProcessor` and the private `Processor` of `body.rs`. A caller
  can no longer pass a name that does not belong to the processor: the
  variable is written from the type. What decides is unchanged:
  `BodyProcessing::chosen` (JSON or XML from a `ctl`) before
  `from_content_type`, which `ctl:requestBodyProcessor=URLENCODED`
  replaces.
- **The HTTPS client is a function (E6).** `https_client::fetch(uri,
  Request { key, body })` and `HttpsAgent::fetch` return
  `Result<Vec<u8>, String>`; the `HttpsClient` object (`new`, `set_key`,
  `set_request_body`, `set_request_type`, `download() -> bool`, then the
  `content` and `error` fields) is gone. With the result in hand two
  failures are no longer dropped: see "A failed remote load and a failed
  HTTPS audit upload are reported" in `MIGRATION.md`.
- **An action has one name (E7, first half).** `Action::name()` returns a
  `&'static str`: the 21 `name: String` fields "as written in the rule",
  kept for the debug log only, are gone, with the name parameter of every
  constructor; the actions without a value are unit structs (`Deny`,
  `Log`, `Capture`, ...). `RuleProperty` is the enum (`Property` and the
  struct pairing it with a written name are gone). `InertAction` is gone:
  `ctl:forceRequestBodyVariable` is a `Change` of `Ctl` that does nothing,
  and `ctl::parse` returns a `Ctl`. `Transformation` is not an `Action`
  (it never was a `RuleAction`); it keeps its written name. Behavior: see
  "Action names in the debug log" in `MIGRATION.md`.
- **An action's value is read once (E7, second half).**
  `actions::seclang::build` is one `match` on the action name: each arm
  says how the value is written (`text`, `quoted`, `word`, `number`, or
  none: `bare`) and hands it to the action's constructor. The `PLAIN`
  table of `(name, Accepts, Build)` is gone, with the second list of the
  words of `allow`, `phase` and `severity`, and `name_and_payload`, which
  split the text a second time. `with_macros` knows `tag` by name and has
  no default arm. Behavior: see "An action says why it refuses a value"
  in `MIGRATION.md`.
- **`DebugLog` is where the lines go, and nothing else (E16).** The trait
  is one method, `write(level, id, uri, msg)`; an implementation no longer
  provides `level`, `set_level`, `file`, `set_file` (and a second `write`
  without a transaction, which the engine never called). The level and
  the file of `SecDebugLog` / `SecDebugLogLevel` are fields of
  `debug_log::Logger`, the `debug_log` of the rule set's properties, which
  also holds the sink: the file, or the `DebugLog` given to
  `RulesSet::with_debug_log`. `DefaultDebugLog` is gone. A custom log gets
  the lines of the levels the configuration enables, as before. Behavior:
  none; an embedder's `DebugLog` loses five methods.
- **Setting up the audit log fails with a message (E12, first part).**
  `create_dir` returns `Result<(), String>` and `audit_log::SetupError`
  is gone (`AuditLog::init` and `merge` return the message): the
  "fails without a report" case it existed for, a storage directory name
  with a NUL byte, is reported like any directory that cannot be created.
  This replaces the section "An explicit 'fails without a report'" above.
  Behavior: see `MIGRATION.md`.
- **A parallel entry that is not written is an error (E12, second
  part).** See `MIGRATION.md`. The third part of the item is not done and
  cannot be: `save_if_relevant` returns `true` with the audit engine off,
  so "Request was relevant to be saved" is logged for a transaction that
  saved nothing, and the upstream regression test "SecDefaultAction:
  status + redirect" expects that line of a configuration without an
  audit engine. The code says so where it returns.
- **The XML and JSON body processors are functions (C13, part).**
  `Xml::parse(cx, body)` replaces `new` / `init` / `process_chunk` /
  `complete`, each called once by the one caller; the two parsers and the
  state of one are locals, not three `Option` fields, and `Xml` is the
  result (the document and whether it is well formed). `json::parse` and
  `json::parse_with_spans` take the depth limit; the `Json` object the
  transaction kept (open containers, path, current key, a sticky
  "depth limit exceeded") is the private state of one parse. Behavior:
  none for XML; for JSON see "A JSON body is parsed on its own" in
  `MIGRATION.md`.
- **`@rbl` (C13, part).** `Rbl::demands_password` duplicated the provider
  (true for httpbl.org alone) and is gone; `RblProvider::UnknownProvider`
  is `Other`.
- **Settings that own their default or their absence (E1, part).**
  `Transaction::rule_engine()` returns a `RuleEngine` (`DetectionOnly`
  when nothing set it, which is what the eight `== Some(..)` comparisons
  amounted to); `rule_engine_state()` stays for the audit log, which
  prints "not set". `RulesSetProperties::unicode_map` is
  `Option<ConfigUnicodeMap { code_page, map }>` and
  `ConfigUnicodeMap::load(file, page)` returns it: the `set` flag, the
  optional map inside it and the half-set state after a failed load are
  gone. `response_body_mime_types` is `Option<MimeTypes { cleared, types
  }>` in place of `ConfigSet { set, clear, value }`.
- **The ABI is a test (C11, part).** `crates/modsecurity-capi/tests/abi.rs`
  builds the shared library and compares its exported `msc_*` symbols
  with `tests/symbols.txt` (the 39 of the C++ library), and its SONAME
  with `libmodsecurity.so.3`. Linux only; it needs `nm` and `readelf`.
- **The regression runner (C12, part).** One `Verdict` per test in place
  of four booleans; the `automake` mode and a file removal that did
  nothing are gone.
- **The nginx layer says which calls can end the request (C5).**
  `Request::finalize`, `run_phases`, `read_body`,
  `release_body_reference` and `add_cleanup` were safe methods that can
  free the request pool (or register a raw pointer for later) while the
  `Request` and slices borrowed from it stay usable: they are `unsafe
  fn` with the contract written down, and each call says why it holds.
  Every `ngx_str_t` is read through the null-safe `bytes()`
  (`complex_value`, the header names, the date header read it directly).
- **The multipart parser takes the body (C13, part).**
  `multipart::parse(cx, header, body, offset) -> Parsed { error,
  no_files_length }` replaces `Multipart::new`, `init`, `process`,
  `multipart_complete`, `error` and `no_files_length`, which the engine
  called once each. `Multipart` is private. Gone with the interface: the
  `initialized` flag and the "process before init" error, the
  `cleaned_up` flag and the `Drop` that ran the cleanup when
  `multipart_complete` was not called, the copy of `SecUploadKeepFiles`,
  and the branch for data in a later piece after the final boundary. The
  test that gave a body one byte at a time is gone with the pieces. The
  golden trace lost its `init ->`, `process ->` and `complete ->` lines
  (120) and nothing else.
- Second review pass (2026-12-07, the `R`/`G`/`S` items of `REVIEW.md`),
  all without a behavior change. Public Rust names that changed:
  `modsecurity_seclang::parse_file` yields `Statement`s (not
  `(Option<Statement>, end)`); `Rule::chain()` iterates a chain;
  `Rule::has_capture` / `has_multi_match` / `has_block` (were
  `has_capture_action`, `has_multimatch`, `has_block_action`), and
  `Rule::has_severity` / `has_log_data` / `has_msg` / `log_data` / `msg`
  / `is_sec_rule` are gone (ask `rule.actions()`); the actions made of a
  string with macros are built by `new` (was `with_rts`), and `status` is
  `actions::status`; `MultiVariable::select(&Selector, ..)` replaces the
  `resolve_with_exclusions` family; `Pm::from_files` and
  `IpMatch::from_file` replace the `PmFromFile` and `IpMatchFromFile`
  types; `modsecurity_transformations::base64` is a module of functions
  (was the unit struct `Base64`); the libxml2 parsers of
  `modsecurity-native` take the whole input (`parse_chunk` is gone);
  `UnicodeMap` (was the alias `UnicodeMapHolder`). The nginx connector
  keeps `modsecurity_transaction_id` as an `Option`.
- Second review pass, continued (2026-12-07), all without a behavior
  change. Public Rust names that changed: the storage trait `Collection`
  has `set` / `update` / `get` / `remove` (were `store_or_update_first`,
  `update_first`, `resolve_first`, `del`), and `compartment_key` takes
  the application; `TxVariables::resolve_all` and `resolve_key` (was
  `TransactionVariables::resolve_multi_matches` with an empty key for
  "all"); `url::decode_form`, `decode_percent` and `percent_decoded`
  (were `urldecode_nonstrict_inplace(.., bool)` and `uri_decode`); six
  transformations have one `transform` function (no `inplace` wrapper),
  and `normalise_path::transform` / `transform_win` replace
  `normalize_path_inplace(value, win)`; the operators that are unit
  structs are used as values (no `new()`); `detect_utf8_character` and
  `validate_url_encoding` are functions; `Collections::new` takes a
  function that gives the storage of a collection
  (`ModSecurity::collection`); `RuleMessage::log(t, code)` and
  `error_log(t)` replace `log(t, LogParts, code)`, and `LogParts` is
  gone (the nginx connector calls `log(t, None)`); `Rule::new` takes
  `RuleActions`.
- **The multipart parser reads the body in place (C13).** `process`
  pushed the body into a 4096-byte buffer one byte at a time and handed
  the buffer over at a line feed or when it was full, with the state of
  a body that arrives in pieces (`buf`, `line_end`,
  `line_end_at_buffer_end`, the carriage return held back at the end of
  a full buffer). `next_piece` now cuts the same pieces out of the body
  as slices, and `process_part_data` gets the data and its line break
  apart instead of cutting the buffer. What the end of the body looks at
  (the last line without a line break) is what `process` returns. The
  golden trace is unchanged, and the old and the new parser gave the
  same trace for the 10,932 inputs of the body fuzz corpus (8
  configurations each) and for 40,000 generated bodies with lines around
  the buffer size.
- **No libstdc++ hash table (C6).** `modsecurity_compat::unordered_multimap`
  (1,189 lines: libstdc++'s bucket layout and prime rehash policy, a
  second seeded index against its quadratic cost, and fixtures generated
  with libstdc++) is gone with its `hashbrown` dependency. Its two users
  changed first, each as a behavior change listed in `MIGRATION.md`:
  `TxVariables` is a vector sorted by lowercased name, and
  `MultiVariable` (`ARGS`, the headers, ...) a vector in the order of the
  request. `modsecurity-collections` no longer depends on
  `modsecurity-compat`.
- **Fewer temporaries in rule evaluation.** A `VariableValue` remembers
  the kinds of its bytes (`VariableValue::byte_summary`), so the test
  for transformations that would change nothing reads a value once and
  not once per rule. `TxVariables` keeps each variable as the
  `VariableValue` a rule reads and shares it; `TxVariables::set`,
  `Collection::store` and `OperatorContext::set_capture` take slices.
  `MATCHED_VAR`, `MATCHED_VAR_NAME`, `MATCHED_VARS` and
  `MATCHED_VARS_NAMES` are no fields of `TransactionVariables`: a match
  is recorded in `TransactionVariables::matches`
  (`variables::matches::Matches`) and the variables are built from it
  when they are read. A `MultiVariable` keeps no copy of its keys, the
  marker of a `skipAfter` is an `Arc<str>`, and the rule message writes
  match offsets and origins into its reference
  (`RuleMessage::push_origin`; `VariableOrigin::to_text` is gone). None
  of it changes behavior (the differential run is identical at each
  step). Measured together: 1,164 to 757 allocations per transaction,
  and 11.5% / 6.6% / 7.6% more throughput (upstream, corpus PL1, corpus
  PL4).

## Audit log encryption (new, not in C++)

`SecAuditLogEncryptionKey`, `SecAuditLogEncryptedParts` and
`SecAuditLogEncryptionCipher` encrypt chosen parts of the JSON audit log to
a public key with HPKE (RFC 9180); `docs/audit-log-encryption.md` is the
user's guide. The design follows the audit log's own model, parts and
directives, rather than a per-field scheme:

- **The unit is the part.** `SecAuditLogEncryptedParts` takes the letters
  of `SecAuditLogParts`, so a part is written in clear, written encrypted,
  or not written. A and Z cannot be encrypted (A places the entry).
  C and I are the same body, so one encrypted encrypts both
  (`AuditLog::encrypted_parts`).
- **One sealed entry.** The entry as it would be written without
  encryption is sealed whole into `transaction.encrypted`; the clear
  entry is that entry without the encrypted parts. Decrypting gives the
  entry back byte for byte, so whatever reads the audit log today reads a
  decrypted one unchanged, and there is one ciphertext per entry instead
  of one per field (one HPKE key exchange per logged entry).
- **Part H is masked, not removed.** Messages are what makes the log
  useful without the key, so they stay, with the request data in them
  replaced by `[encrypted]`: the match message whole (its operator
  parameter is request data when a macro made it, and gives the value
  away when the operator tests for one value; its variable name is the
  client's), the reference (offsets and lengths), `logdata`, and the
  ranges of `msg` that macros expanded (`RunTimeString::expand_with`
  records every macro range for this). The error log and the
  intervention log follow H (`AuditLog::masks_message_data`), and the
  Concurrent index line follows B.
- **Fail-closed.** A part to encrypt is never written in clear: with no
  key, or with the native format (no place for the sealed entry), it is
  left out and the debug log says so; a sealing error drops the entry. A
  cross-directive check at load time was not possible, because nginx
  loads a location's rules before it merges them with the server's.
- **The cipher is a directive, the key exchange comes from the key.**
  X25519 or P-256 keys, as `openssl genpkey` writes them; the key id in
  the entry is OpenSSL's SHA-256 fingerprint of the public key, so key
  rotation is a matter of keeping old private keys.
- **Behind a feature.** `audit-log-encryption` (default on) brings `hpke`,
  `pkcs8`, `sec1`, `sha2` and `base64`; without it the key and cipher
  directives are refused. `modsec-audit-decrypt` (a binary of the engine
  crate) opens the entries; the C API is unchanged.

Not done yet: the native format, and `ctl:auditLogEncryptedParts`.

## Score removal (new, not in C++)

`SecRemoveScoreById`, `SecRemoveScoreByTag` and `ctl:removeScoreById`
come from the ModSecurity fork `secunity/ModSecurity` (`FlowSec/master`),
with its behavior and its regression tests; the user-facing description is
in MIGRATION.md. What differs is where the work is done:

- **Load time.** A `setvar` knows when it is built whether it sets a score
  (`SetVar::sets_a_score`: its key's literal text has `score`); the fork
  lowercases and searches the name on every match. The plan's `Link` has
  a `Score`: whether the rule sets one, the id of its chain's first rule,
  and whether a directive removes the chain's scores. At run time a match
  costs a check of a flag; a `ctl:removeScoreById` adds a lookup in the
  transaction's ranges.
- **One list of `setvar`s.** `Link::set_vars` (those of
  `SecDefaultAction`, the rule's own, those of `SecRuleUpdateActionById`)
  is what the evaluation runs and what the load-time analysis simulates.
- **Folding.** A chain whose scores a directive removes, or that a
  `ctl:removeScoreById` met before it may name, is not decided by the
  analysis (`Kept`): a folded step would neither skip the score nor put
  the rule in `score_removals`.


## Stored collections are swept a part at a time, and LMDB keeps a reserve

The sweep of the whole file in one transaction (above, "Stored
collections sweep their file") did not hold for a large file. Measured
through nginx with a new key per request and `expirevar` of 60 seconds,
on the 1 GiB LMDB file: 8 million records fill it in a few minutes; the
sweep then copies every expired pair into memory (500 MB per worker),
holds the write lock for seconds (requests waited up to 1.8 s), and
fails with `MDB_MAP_FULL`, because deleting the records of a full map
needs as many free pages as it has records' pages. The file stayed full
for good: 2.9 million failed writes a minute per worker.

Two changes:

- **The sweep is a few records per write.** `Store::delete_among(from,
  limit, doomed)` looks at the next `limit` keys from a key on and
  deletes the doomed ones, in one write transaction, and says where to go
  on. Every 16th write of a process (`Sweeps::EVERY`) makes one step of
  64 records (`Sweeps::LOOKED_AT`), in key order and round again, so the
  file is swept at four times the rate it is written to and holds no more
  than a third more than its live records. A write that finds the file
  full makes 16 steps and tries again. `Sweeps` is now a position and a
  count of writes: the timers (five minutes, ten seconds when full) are
  gone. `delete_where` stays for the walk that deletes the expired
  records of the prefix it read.
- **LMDB does not fill its map to the last page.** A map that is full
  has no room for a delete either (LMDB copies the pages a transaction
  changes, and merging two pages takes more), so no page ever comes
  back: `lmdb::tests::a_reserve_keeps_a_full_map_usable` shows both.
  `Txn::leaves_room` compares the pages of the database, as the
  transaction leaves it, with the map less a 64th (16 MiB of the 1 GiB);
  a write that adds a record and leaves less is given up as
  `MDB_MAP_FULL`.

Measured the same way afterwards, with `expirevar` of 300 seconds (the
file fills with records that have not expired): the file stops at 1,009
MB; the writes fail for one minute, until the first records expire, and
then go through again under the same load; a worker's own memory stays
at 3 to 5 MB, and no request waits more than 150 ms. (Both runs with
LMDB opened `MDB_NOSYNC`, which is not in this change: with a flush per
commit the same load writes 280 records a second and the file does not
fill in a test.)

A file that an earlier version filled to the last page stays full: it
has to be deleted once.

## A write of a persistent collection has a timeout

`SecCollectionTimeout` (`MIGRATION.md`) is a property of each record: its
last write plus the timeout, a second time beside the one `expirevar`
gives (`CollectionData::timeout`, `"__timeout_":` in the stored record),
and a record is expired when either has come. So nothing else had to
learn about it: readers, the sweeps and `update` ask `is_expired` as
before.

The timeout belongs to the rule set and the storage to the engine, which
several rule sets share, so it is given with each write: `set`, `update`
and `set_expiry` of the `Collection` trait take it, and a transaction's
`CollectionBinding` holds the one of its rule set (`Collections::new`), as
it holds the record's key. The actions and Lua call the binding as
before.

## The folded plan and the keys a connector sets

The analysis of the folded plan took every TX key as absent at the start,
so a rule that read only a key the connector sets before the rules
(`Transaction::set_tx_var`, nginx's `modsecurity_tx_var`) was folded as
never matching. `RulesSet::declare_tx_vars` declares those keys: the
analysis takes them as unknown at the start of the connection and request
headers phases, and the plan is recompiled. The nginx connector declares
the keys of `modsecurity_tx_var` in each merged configuration, before
`prepare`. A transaction whose connector sets a key the rules name
(`analysis::Report::tx_keys`) and did not declare follows all the steps
(`Plan::relies_on`, `EvalState::tx_set_before_rules`), so a connector that
declares nothing is right, only slower. `docs/load-time-specialization.md`
("Keys the connector sets") has the reasoning.

Compatibility: `declare_tx_vars` is a new method; nothing else of the
public API changes. A merged rule set keeps the declarations of both.


## The JavaScript challenge (new, not in C++)

`crate::challenge` signs and checks the tokens of a stateless JavaScript
challenge: `CHALLENGE_TOKEN` (a computed variable) issues one,
`@verifyChallenge` checks `<token>.<nonce>`, and `SecChallengeKey`,
`SecChallengeDifficulty` and `SecChallengeLifetime` are settings (the keys
an `Arc`, shared like the GeoIP database). The functions that do the work
(`issue`, `verify`) take the key, the time and the client as arguments, so
the tests give them a fixed time; `token_for` and `verify_for` read them
from the transaction. `rules/challenge.conf` and `rules/challenge/` (the
page's script, the nginx snippet, the crawlers' networks) use them, and
`docs/challenge.md` describes the whole.

`@verifyChallenge` is the second operator the engine builds itself (after
`@inspectFile`), because it needs the transaction. `Operator::evaluate`
handles the matchers and sends the engine's operators to
`evaluate_in_engine`, which is not inlined: with their arms inlined, the
rule loop compiled differently and every CRS request ran about 0.6% more
instructions. Adding an engine operator should keep that shape.

Compatibility: new directives, a new variable and a new operator; nothing
existing changes. `sha2` and `base64` are no longer optional, and `hmac`
is a new direct dependency (already in the tree).


## The transformations crate stands on its own

`modsecurity-transformations` says what the engine needs to know about a
transformation, and is checked without the engine:

- `Transformation::ALL` and `name()` (the spelling of the SecLang
  reference) replace the crate's private table of lower-case names and
  the copy the `transaction` fuzz target had; `from_name` compares with
  `eq_ignore_ascii_case` and does not allocate. The engine keeps the name
  as the rule wrote it (a `Box<str>`), because the debug log prints that.
- `uses_context()`: whether the result depends on the `Context` (only
  `urlDecodeUni`, for the unicode map). The folding of the plan at load
  time asked for `urlDecodeUni` by name.
- `UnicodeMap::parse(text, code_page)` reads a code page of a
  `SecUnicodeMapFile`, which the engine did. The engine finds and reads
  the file, and reports a file that cannot be read or is empty.
- `pub use modsecurity_compat::chars` is gone: nothing outside the crate
  used compat's helpers through it.
- `tests/upstream.rs` runs the upstream vectors
  (`secrules-language-tests/transformations/*.json`, 368 of 34
  transformations) on the crate; `none` and `uppercase` have none and
  are covered by the unit tests, and the test fails if that list goes
  out of date. The engine's `unit_tests` runner still runs them through
  the `t:` action.
- The `transformations` fuzz target checks, on any value, that no
  transformation panics and that `leaves_unchanged` and `keeps_plain`
  hold, which the engine relies on to skip work (see "Transformations
  that cannot change a value do not run"); the crate's
  `tests/fuzz_regressions.rs` replays its findings.

The decoders that request parsing and the body processors also use
(`url`, `base64`) moved to `modsecurity-codec` (below).


## Transformations write into buffers the caller keeps

`Transformation::apply(value, &mut Buffers, &Context)`: a transformation
that cannot rewrite the value where it is (the three base64 ones,
`hexEncode`, `urlEncode`, `utf8toUnicode`) writes the new value into the
scratch buffer of `Buffers` and swaps the two, so both keep their
capacity; `length`, `md5` and `sha1` write into the value after clearing
it. They used to build a new `Vec` and drop the caller's. The engine
keeps one `Buffers` per transaction, with its other evaluation buffers
(`EvalScratch`); `Transformation::transform`, for the callers outside
rule evaluation, makes an empty one (which allocates nothing until a
transformation needs it).

A test applies every transformation with buffers another one has used
and compares with fresh ones; the upstream vectors, the classes test and
the fuzz target share one `Buffers` across all their calls.


## The byte encodings are a crate: `modsecurity-codec`

`hex` (the digits of a byte and the byte of two digits, which were in
`modsecurity_compat::chars`), `url` (`%XX` and `+` decoding, in place),
`base64` (strict and forgiving decoding, encoding) and `in_place` (the
loop of the decoders whose escapes decode to at most one byte) were
shared by the engine, the body processors and the transformations, but
lived in the transformations crate and in compat. They are now one crate
at the bottom of the workspace, with `base64` as its only dependency:

    codec <- compat, body, operators, transformations, engine
    transformations <- engine

so `modsecurity-body` no longer depends on the transformations, and
compat keeps what reproduces C on purpose (`is_space`, `c_str`,
`strtoll`, the `std::string` corner cases, the log escaping).

Nothing in the codec reads a value as a C string. `base64::decode` used
to stop at the first NUL byte; that is a C habit of its two callers, so
they cut the value themselves: `t:base64Decode` (the upstream vectors
depend on it) and the user name of `REMOTE_USER` from an `Authorization:
Basic` header. What they give is unchanged.

The hexadecimal helpers have shorter names in their own module:
`hex::digit`, `hex::pair`, `hex::lower`, `hex::upper`, `hex::encode`
(`hex_digit`, `hex_pair`, `hex_lower`, `hex_upper`, `string_to_hex`).

## The transformations no longer read a byte at a time

Several transformations kept the loop of their C++ code: a test of
every byte against each mark or escape they look for. They now search
(`modsecurity_codec::find::first_of`: the first four bytes one at a
time, then `memchr`, `memchr2` or `memchr3`) and move what lies between
in blocks:

- the decoding loop of `in_place` (urlDecode, urlDecodeUni, jsDecode,
  cssDecode, escapeSeqDecode, htmlEntityDecode, removeCommentsChar, the
  engine's URL decoding), whose start bytes are a byte string;
- removeComments and replaceComments, which went from a state machine
  with an `incomment` flag to a search from one mark to the next;
- utf8toUnicode, which copies runs of ASCII and writes `%uHHHH` with
  `hex::lower` instead of `write!`;
- the parity transformations, with `count_ones()` instead of the
  `0x6996` bit trick.

Each old implementation was compared with the new one on generated
values when it was replaced. It is not kept: the tests of each module
hold the cases, with the values expected. A long value with few marks costs a small fraction of what it
did; a value made only of escapes or empty comments costs up to two
and a half times as much (the setup of each search). On CRS traffic the change is
within 0.1% (callgrind, instructions per request).

Changing the parity transformations showed a C++ accident: the parity was
counted with the high bit of the input, which the transformation then
overwrites. It is now counted on the seven low bits (MIGRATION.md).

## Every transformation has a module, and its tests name it

`t:length`, `t:md5`, `t:sha1` and `t:urlDecode` were written in
`Transformation::apply`, with their tests in `lib.rs`; they are the
modules `length`, `digest` and `url_decode` now, so `apply` is one line a
transformation, in the order of `ALL`. A transformation is the
`transform` of the module of its name; those that are forms of one
another share a module that names each by what sets it apart
(`case::lower`, `digest::md5`, `parity_7bit::even`, `trim::left`, was
`trim::ltrim`). The value is `value` everywhere (was also `val` and `s`).

The tests of a module call a transformation as a rule does, by its name
(`LowerCase.of(b"A")`, and `of_with_map` for `t:urlDecodeUni` with a
unicode map), and no longer the function of the module with a value they
made mutable first. No behavior changes.

## The SecLang crate is a syntax library

`modsecurity-seclang` was the engine's grammar in a crate of its own: it
was tested only through the engine, gave positions at statement and
action starts only (counted in its Latin-1 text, not in the file), had
error messages in libmodsecurity's words, two entry points between which
each reader wrote the fallback after a syntax error, and left the values
of the setting directives to the engine. A review of the crate asked
for six steps, each a commit (or two) of its own:

1. **Tested, fuzzed and measured on its own.** Snapshot tests (`insta`)
   of the syntax tree of `modsecurity.conf-recommended`, the rules of
   this repository, the test data, the rules of the whole regression
   suite and (with `CRS_DIR`) CRS, and one named test per form or quirk
   of the grammar (`tests/grammar.rs`). The renderer
   (`tests/common/render.rs`) reads each input both ways and checks
   that the reads agree and that every span is where its node is; the
   fuzz target `seclang_syntax` runs the same renderer. A Criterion
   bench reads CRS both ways (`benches/parse.rs`).
2. **`SyntaxError { span, kind }`.** The words of the message ("Invalid
   input: ...", "Unexpected end of line.") are the engine's.
3. **The text of the tree is a `Text`.** The grammar reads one `char`
   per byte (Latin-1); a `Text` gives its content only as the file's
   bytes (or as UTF-8, lossily), so that no reader takes the Latin-1
   text for the file's. Offsets are in the file's bytes (two behaviour
   changes came with this: an error's column counts bytes, and a syntax
   error quotes the file's text as UTF-8; MIGRATION.md).
4. **Spans on every node** (statement, target, variable, operator,
   value, action, macro), and `Source::position(offset)` for the line
   and the column (a table of the file's line feeds, built with
   `memchr` when the `Source` is). The engine's forward line counter
   is gone. The engine still reports its errors at the directive or
   the action being built.
5. **One way to read a configuration:** `statements(&source)`, an
   iterator of `Result<Statement, SyntaxError>` that reads the file at
   once when it can and statement by statement (each when it is asked
   for) when it cannot. `statements_one_by_one` and
   `Statements::at_once` are hidden, for the tests. The engine's
   `load_with` is one loop.
6. **The forms of the setting directives** are the crate's
   (`setting::SETTINGS`), and `Directive::Setting` has the value read in
   its form, or why the line is not one (`Refused`: unknown directive,
   not a value, trailing text). The engine's `settings.rs` keeps what
   each directive does (`effect`); tests check that every directive of
   the crate's table has an effect and that every word of a choice is
   one the effect knows. To make the forms independent of the build,
   `SecAuditLogEncryptionCipher` takes a cipher name in every build
   (MIGRATION.md).

And the small items: `UpdateBy` is matched by its three names;
`ActionKind` documents that the values of plain actions (`t:`, `ctl:`,
`id:`, ...) are left as written; the `Option` around action lists is
documented (no list is not an empty one); the audit log part letters of
`ctl:auditLogParts` are the engine's (`Parts::is_letter`).

Kept: `pest` (the grammar is short and its quirks are documented next
to the rules that have them); `#[non_exhaustive]` waits until the crate
is published.

Compatibility: apart from the three behaviour changes above, the parser
builds the same. `parser::tests::dump_outcomes` (CRS, the repository's
configurations, the regression suite's rules and the generated lines:
13,904 outcomes) is identical between the parent of the series and its
end in the default build, and without the default features differs in
the 60 `SecAuditLogEncryptionCipher` lines only; step 6 was also checked
on its own in the three builds. (The two changes for bytes beyond ASCII
do not show in the dump, whose configurations are ASCII; they have their
own tests.)

Cost: rule load (CRS PL4, callgrind) 1,272.8M -> 1,274.0M instructions
(+0.09%), most of it the spans; the request path is unchanged (per
request within 0.15%, which is noise). The Criterion bench read CRS
(v4.8.0) at about 50 MiB/s at once and 40 MiB/s statement by statement
when it was added.

## The content of a multipart part is a range of the body

The multipart parser is given the whole body (the engine has it for
`REQUEST_BODY` and the audit log in any case), and it treated it as a
stream: every line of a part was appended to a buffer of the part, with
the line break before it held back in another, and written to the file
of an upload with one `write` for the line and one for the line break.
The positions of the values were counted along the way, in three
different manners.

Now a part has `content: Option<Range<usize>>`, from its first line of
data to the end of its last one. What followed from that:

- **One write for a file.** `TmpFile::store` writes the range when the
  boundary after the part is read. `write` calls of one request: 51,155
  -> 1 (text 1 MB), 511,505 -> 1 (text 10 MB), 82,667 -> 1 (binary
  10 MB).
- **No copy of the content in the parser.** `ARGS` and
  `FILES_TMP_CONTENT` are read from the body; the body of an upload was
  in memory three times (the body, the part, the variable) and is there
  twice.
- **Origins are ranges of the body** (`Context::add(entries, key, value,
  at: Range<usize>)`): the parser no longer knows where the body is in
  the transaction (`Context::offset` is gone), and the transaction adds
  it in one place (`multipart_origin`). The offsets that were wrong are
  right as a consequence (MIGRATION.md); the wrapping arithmetic is
  gone.
- **A temporary file has one owner.** `MultipartPartTmpFile` was an
  `Arc` with a `Mutex<Option<File>>` and two atomics, shared between the
  part and the transaction and deleted from either. `TmpFile` is a plain
  value: the parser makes and writes it, `Parsed::tmp_files` hands it to
  the transaction, which deletes it when it is done (`delete`, with the
  debug log) unless it is kept. A file that could not be made is an
  `Err`, not a state of the type.
- **A smaller `Context`:** `set`, `add`, `set_files_combined_size` and
  `upload_file_prefix`. `set_with_len` and `add_with_len` (one use
  each), `offset`, `uploads` (read for every line; `parse` is given the
  settings) and `keep_tmp_file` are gone.
- **The flags are reported once.** A final boundary without a line end
  is handled before them; they were reported, then some again.
- Gone as dead: the "Invalid boundary (final duplicate)" branch, the
  `bool` of `complete`, an implied length check.

Compatibility: the trace of the parser on the 88 bodies of
`tests/support` (every variable, debug line and result) was compared
before and after with the positions left out: 77 are identical, and the
other 11 differ in what is listed here and nothing else. The debug line
`MultipartPartTmpFile: Create filename= ...` is gone (`Multipart: Created
temporary file N (mode ...): <path>` says the same). The file of an
upload that is cut short is empty until it is deleted, where it had the
lines read so far; `FILES_TMPNAMES` does not name it either way. A file
that could not be made is not "marked for deletion" in the debug log.
The differential run is identical.

Benchmark (`cargo bench -p modsecurity --bench request_body`, median,
before -> after): text 1 MB counted 2.08 -> 1.62 ms, saved 12.7 ->
1.83 ms; text 10 MB saved 131 -> 20.4 ms; binary 10 MB counted 10.0 ->
9.41 ms, saved 33.0 -> 12.4 ms; 10,000 fields 13.7 -> 11.9 ms. JSON and
XML are not touched (17.8 -> 17.4 ms, 5.47 -> 5.67 ms, 13.3 -> 13.2 ms:
noise).

Not done, on purpose: a streaming parser fed while the body arrives. The
engine keeps the whole body, and the rules of phase 2 run after it; and
refusing a body during the parse (BODY-1 and BODY-4 of REVIEW.md) is the
owner's decision.

## modsecurity-body: one way to name and to configure

After the multipart rework the crate was read again as a whole, for what
its three processors did differently for no reason:

- **Settings are an argument.** `multipart::parse` takes `Uploads` and
  `json::parse` the depth limit; `xml::Context` had `external_entities`
  and `args_mode` as methods. `Xml::parse(cx, Settings, body)` takes
  them, and the trait is `add_argument` alone.
- **Names.** The multipart parser is `Parser` and a part is `Part`
  (they were `Multipart` and `MultipartPart`, with a part in a variable
  `mpp`, the names of the C++ classes); JSON's `JsonContainer` and
  `JSON_*` constants lose the prefix their module already gives.
- **Two things were called `Refused`** in the multipart parser (why a
  line ends the parsing, and the message of a refused Content-Type
  header): the second is a plain `&'static str` in a `Result`.
- **Functions that use no parser are functions:** the three character
  checks of the Content-Type and Content-Disposition headers were
  associated functions of the parser.
- **XML errors go through one `fail`,** which writes them in the debug
  log; two of the five were not written there.
- **`modsecurity-native` is an optional dependency,** with the `libxml2`
  feature: nothing else in the crate uses it.
- The crate documentation says how each processor reports (JSON calls a
  closure; the other two have a context trait for the debug log) and
  that upload files need Unix permissions.

No behaviour changes, except the two debug log lines. A test pins that
`form-data` and its parameter names are read in lower case only
(`Form-Data`, `Name=` are refused, the body is in error), with the
reason next to the comparison.


## libinjection: the detectors are the API, and plain values skip them

After an outside review of `crates/libinjection` (2026-12-15; what
became of each point is in `REVIEW.md`, K13):

- **The API is `detect_sqli`, `detect_xss` and their findings.** The
  tokenizers, tokens and `fold` were public for libinjection's suites,
  which were integration tests; the suites are unit tests
  (`sqli::suite_tests`, `xss::html5_tests`).
- **`fold` returns its tokens** (`Folded`: at most six, in place), and
  `detect_sqli` allocates nothing. The tokens not read yet are a `Rest`.
- **An HTML name is spelled once** (`blocklist::Name`: lower case, no
  NULs), and the tables are searched for it. The SQL keyword lookup is
  one function. Neither is faster: see the commit for what was measured.
- **A value that cannot match is not looked at.** `detect_xss` answers
  a value without `<` and `=` at once, and the two operators say
  `never_matches_plain`, as `@rx` and `@pm` do: the engine does not
  give them a value of ASCII letters and digits. Each claim has a test
  in the crate. An operator built with another detector
  (`with_detector`, the unit suite's) is given every value.
- **A tokenizer of HTML follows a `Reading`:** the old browsers', which
  libinjection's suite pins, or the standard's. `scan` asks for the
  second when the first met a construct they read differently.
- **The operators keep the finding** (`Detection<Fingerprint>`,
  `Detection<xss::Finding>`), and `@detectXSS` writes it in the debug
  log.
- **A fuzz target, `libinjection`,** calls the two detectors alone.

Compatibility: the verdicts changed only where `MIGRATION.md` says so
(`@detectXSS`, `@detectSQLi`), all of them towards more detection. The
debug log line of an XSS match has the finding after it.

## The crates depend on what they use: no `modsecurity-compat`

The first stage of the architecture review: each crate's dependencies are
the ones its code needs, and a test holds the graph.

- The key exclusions (`!ARGS:name`, `!ARGS:/regex/`) are in
  `modsecurity-collections`, the only crate besides the engine that
  filters by them. `modsecurity-types` was linking PCRE2 for them; it now
  depends on no crate of the workspace.
- `modsecurity-compat` grouped code by why it existed (it reproduces a C
  or C++ library) rather than by who used it, so every crate that needed
  a byte class also got the JSON reader, and the nginx connector depended
  on it for one function. Its parts went to their users: `chars` and
  `cnum` to `modsecurity-codec`; the JSON reader and its tree to
  `modsecurity-body` (`json::reader`, beside the JSON body processor);
  the JSON writer to the engine (`utils::json_writer`, used by the audit
  log and the rule messages only); `strerror` to `modsecurity-codec`
  (`errno`, beside `chars` and `cnum`: the body crate links
  `modsecurity-native` only for libxml2). The nginx connector has its own `c_str`
  and depends on `modsecurity` only. The syntax and transformation tests
  read their JSON files with serde_json (a dev-dependency); for those
  files both readers give the same strings.
- `crates/modsecurity/tests/dependency_graph.rs` compares `cargo
  metadata` with a table of the allowed edges between workspace crates
  (dev-dependencies are not checked). A new edge is a change to the
  table, made on purpose.
- The `curl` feature, a second name of `https-client`, is gone.

Compatibility: no behaviour changes; the moved code is unchanged apart
from paths. The differential report is identical to master's. A build
that asks for `--features curl` fails (MIGRATION.md).

Cost (callgrind, instructions, master -> this series): rule load CRS PL4
1,273.5M -> 1,273.3M; per request upstream 1,209,415 -> 1,207,321, PL1
corpus 1,407,592 -> 1,405,398, PL4 corpus 2,646,715 -> 2,642,382 (all
within 0.2%: with fat LTO the crate boundaries cost nothing).

Not done here, from the same review: the JSON writer could become
serde_json (on hold in PLAN.md); the tree is used outside tests only to
decrypt audit log entries.

## Rules are built once: `RulesBuilder` and `Rules`

`RulesSet` was loaded, merged and run as one value. Its plan was a
`OnceLock<Plan>` that the first transaction (or `prepare()`) compiled and
that every load, merge and `declare_tx_vars` reset, so the plan matched
the rules only if those calls came in the right order.

Now loading and running are two types. A `RulesBuilder` loads, merges
built `Rules` (a connector's parent level is complete when a child merges
it) and takes `declare_tx_vars`; `build(self)` compiles the plan and gives
`Rules`, which do not change and which transactions, the inspection API
and the tower layer take. `Rules::into_builder` gives the builder back.

- The C API keeps its contract. Its `RulesSet` is a capi type: a builder
  until a transaction or a merge needs the rules, then the rules, built
  once (concurrent `msc_new_transaction` calls may ask), and a builder
  again when rules are added (the contract already says that no
  transaction of the set is alive then). It builds after
  `msc_rules_merge`, where it compiled the plan before.
- The nginx connector keeps a level's builder until its configuration is
  merged: a child merges its parent's rules, built once for all its
  children, and an enabled level builds its own. One more plan is
  compiled at startup than before, the `http` level's.
- The errors still accumulate in the builder, as the C API reports them;
  a merge whose settings fail still succeeds and only records the error
  (`Rules` keeps them for `into_builder`). Making that an error is a
  behaviour change of its own, not done here.

Compatibility: the Rust API changes (`RulesSet::new` + `load` becomes
`RulesBuilder::new` + `load` + `build`; `prepare` is gone); the C API, its
ABI and the nginx directives do not.

## Client fingerprints without patches to nginx and OpenSSL

The container image had its nginx and OpenSSL built from source, with the
patches of nginx-ssl-fingerprint, for the JA3, JA4 and HTTP/2 fingerprints
of clients. An OpenSSL fix then waited for a new image, the patches had to
fit each release, and their C code parses what any client sends.

Now a module of this repository has the same variables and directives
(`connectors/nginx-fingerprint`), and the image has the official nginx and
Debian's OpenSSL. Three parts:

- `crates/client-fingerprint` reads a ClientHello and the first HTTP/2
  frames. It has no `unsafe` code and no nginx, so it is tested by `cargo
  test` and fuzzed alone.
- `connectors/nginx-fingerprint` is how the bytes get there: OpenSSL's
  message callback, and the function pointer nginx reads a connection with.
  Nothing in nginx tells a module when a TLS handshake is complete, and
  nginx reads at once when one did not have to wait; `http2.rs` says how
  the module gets in between.
- `connectors/nginx-common` is what both modules need of nginx (the log,
  panics in a handler, values in a pool), moved out of the ModSecurity
  module.

It is a module of its own, not a part of the ModSecurity one: who needs
the fingerprints only does not load a rule engine, and the two change for
different reasons. The rules get a value through `modsecurity_tx_var`.

What is different from nginx-ssl-fingerprint is in the module's
`README.md`.

Not done: a build against BoringSSL or LibreSSL.
