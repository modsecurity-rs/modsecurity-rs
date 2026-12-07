# Code review, 2026-12-01

A review of `master` at `89cc4d8` for readability, design and performance,
plus a pass over the open issues of the upstream ModSecurity projects.
It is a list of findings: no code was changed. Ids (`E1`, `C4`, `P2`,
`U1`) are for referring to an item; within a section the items are ranked
by value.

How it was made: four independent passes (the engine in `crates/modsecurity/src/`; the
crates, connector, tests and CI; a profile of the request path; the
upstream issues). The first two read the code and ran nothing. Items
already in `PLAN.md` (open questions, on hold, decided against) are not
repeated. When an item is done, record it in `REFACTORING.md` or
`MIGRATION.md` and remove it here; delete the file when it is empty.

## Where to start

**Bugs that affect what is inspected or stored**: done (recorded in
`MIGRATION.md`); the other upstream bugs are in U1.

**Design, by what it would simplify most**

1. Settings resolved once, with their defaults in one place (E1).
4. The hash multimap that reproduces libstdc++'s order: needed by one of its two users, 1,189 lines (C6).
5. Test hooks out of production code (C8, C7); CI gates for the fuzz regressions and the C ABI (C11).

**Performance** (estimates; nothing was implemented)

A PL1 request is 365 rule evaluations, 984 operator runs, 1,512
transformations and about 2,300 allocations in 177 µs. The profile is
flat, so the gain is in many small items: skipping transformations that
cannot change a value (P1, 6-10%), not recording `MATCHED_VAR*` nobody
reads (P2, 5-6% and a quarter of the allocations), cheaper TX lookups
(P3), a per-rule check for `ctl:ruleRemoveTarget*` (P4), and six items of
1-3% each. Together an estimated 20-30% at PL1.

**Decisions for the owner** (behavior or detection changes): E2 (which
configuration wins for the audit log in a merge), U1 #3766 (a
`SecDefaultAction` applying to earlier rules), #3610 and #3782 (multipart
strictness), C6 (the order in which a collection is visited).

## Engine design and readability (`crates/modsecurity/src/`)

Read from the code; none of these was checked against the test suites, so
"behavior: none" means "as far as the code shows".

### E1. Settings keep "not set" into the request path; defaults live at the use sites
- **Where:** `crates/modsecurity/src/rules_set/properties.rs` (`settings!`).
- **Done:** the rule engine (`Transaction::rule_engine()` owns the default), the unicode map (`Option<ConfigUnicodeMap>`, `load` returns it), the mime types (`Option<MimeTypes>`).
- **Left:** booleans with different defaults read raw (`response_body_access != Some(true)`, `request_body_access == Some(false)`, `xml_external_entity == Some(true)`), each in one accessor already; limits are `Option` plus a 0 sentinel (`request_body_limit.unwrap_or(0)` then `limit == 0 ||`), where 0 is also what the directive's `0` means.
- **Size:** S. **Behavior:** none.

### E2. One merge, three precedences
- **Where:** `crates/modsecurity/src/rules_set/properties.rs:328-371`, `crates/modsecurity/src/audit_log/mod.rs:346-373`, `properties.rs:59-66`.
- **What:** in `merge_properties(from, to)` settings, debug log and default actions are "`to` wins"; `AuditLog::merge` and `ConfigUnicodeMap::merge` are "`from` wins". nginx merges child <- parent (`connectors/nginx/src/module.rs:506`), so a location's `SecRuleEngine` beats the server's, but the server's `SecAuditLog` / `SecAuditEngine` / `SecAuditLogParts` beat the location's. Inherited from C++, not in `MIGRATION.md` or `PLAN.md`. The signature is also the odd one out (associated fn `(from, to)`; every other merge is `&mut self, from`).
- **Change:** one precedence (the child's value wins); the audit log's scalar fields through the same `Option` merge; `fn merge(&mut self, from: &Self)`.
- **Size:** S-M. **Behavior:** yes (audit log and unicode map precedence across merged configurations): needs a decision and a `MIGRATION.md` entry.

### E3. `ctl:requestBodyProcessor=URLENCODED` does not undo a chosen JSON or XML
- **Where:** `crates/modsecurity/src/actions/context.rs` (`set_request_body_processor`), `crates/modsecurity/src/transaction/body.rs` (`request_body_processor`).
- **What:** (the four types are one `BodyProcessor` now.) `URLENCODED` replaces what the `Content-Type` says, not the processor a rule chose: after `=JSON` then `=URLENCODED`, JSON still parses while `REQBODY_PROCESSOR` says URLENCODED. Without libxml2 a body chosen as XML silently falls back to the content-type processor.
- **Change:** the last `ctl:requestBodyProcessor` wins.
- **Size:** S. **Behavior:** the JSON-then-URLENCODED case: owner's decision.

### E13. `append_body`'s `bool`
- **What:** `append_body` returns `false` only for ProcessPartial (Reject and "dropped" both return `true`); it is what `msc_append_request_body` returns. The `ArgumentWriter { .. }` literal is written three times (two of them cannot use `argument_writer()`: they borrow the body next to it).
- **Looked at, left:** an enum would be mapped back to the same `bool` at its two callers.

### E15. `XML:/xpath` reads the rule's `xmlns` actions around the plan
- **What:** `Rule::xml_namespaces` reads `exceptions.added_actions` itself although the rule's `Link` holds them.
- **Looked at, left:** passing the link means a new parameter of `Variable::evaluate` and of macro expansion, for one variable; the lookup is by rule id and only runs for an `XML:/xpath` target.

### Checked and found fine
`inspection.rs` (typestate stages), `middleware.rs`, `intervention.rs` (`PendingIntervention`), `rules_set/plan.rs`, `rule/actions.rs`, `eval/phase.rs`, `actions/context.rs` and `MatchContext`, `run_time_string.rs`, `variables/table.rs`, `rule/id.rs`, `rule/property.rs`, `audit_log::Parts` and the `Writer` enum, `expire_var.rs`, and the typed errors `LoadError`, `SetupError`, `VariableError`.

## Crates, connector, tests and CI

Read from the code; nothing was built or run, and the DoS costs are estimates.

### C6. `unordered_multimap.rs` (1,189 lines): one real user; the other never holds duplicates
- **Where:** `crates/modsecurity-compat/src/unordered_multimap.rs`; users `crates/modsecurity/src/variables/multi.rs:44`, `crates/modsecurity-collections/src/transaction.rs:14` (the in-memory backend moved to a `BTreeMap`, see REFACTORING.md).
- **What:** `TransactionVariables::set` does `find_mut` before `insert`, so keys are unique there. Only `MultiVariable` (`ARGS` and the like) needs a multimap. The file reproduces libstdc++'s bucket order (prime table, rehash policy, before-pointers) and then adds a second, seeded index to undo the quadratic cost of that layout. CLAUDE.md allows the visiting order to change.
- **Change:** (a) TX on a plain case-insensitive map; (b) as its own step, an insertion-ordered multimap (entries in a `Vec`, an index on the lowercased key), about 150 lines.
- **Size:** (a) S, (b) L. **Behavior:** the order in which a whole collection is visited (the suites and the differential would show what depends on it).

### C7. `json.rs` in compat: the tree is test-only
- **What:** `JsonValue`, `TreeBuilder`, `parse_tree` (about 100 lines) are used only by the test runners and three test modules, but ship in the production crate and through `modsecurity::internal`.
- **Looked at, left:** the runners are binaries of the engine crate and reach the tree through its public API; a `testing` feature would have to be required by them and by `cargo test`.

### C10. libxml2: hand-declared struct layouts and an unchecked minimum version
- **Where:** `crates/modsecurity-native/src/libxml2.rs:79-112,146-158,193-194,372,384`; `crates/modsecurity-native/build.rs`.
- **What:** `xmlParserCtxt` (leading members), `xmlError`, `xmlNodeSet`, `xmlXPathObject` and all of `xmlSAXHandler` are transcribed by hand and read/written through. (Done: `build.rs` asks pkg-config for libxml2 2.14 and stops with a message when it is older.)
- **Looked at, left:** the 2.14 accessors do not replace `xmlParserCtxt`: `userData` has a getter only and is set around every call, and `myDoc` has to be taken out of the context. `wellFormed` alone could become `xmlCtxtGetStatus`.
- **Left:** a pinned CI image (`ubuntu-latest` installs whatever `libxml2-dev` it has).
- **Size:** M. **Behavior:** none.

### C11. CI gaps
- (Done: `cargo test` replays `fuzz/regressions/` for the `body` and `seclang` targets, `crates/modsecurity/tests/fuzz_regressions.rs`. The `transaction` target takes `arbitrary` input and is still replayed by hand.)
- (Done: `crates/modsecurity-capi/tests/abi.rs` compares the exported `msc_*` symbols with `tests/symbols.txt` and checks the SONAME. Signatures are not checked.)
- (Done: CI runs the test of the axum example.) The connector has `test = false`, so its pure logic has no unit tests; `test/nginx/smoke.sh` is manual.
- The `body` fuzz target never sets `SecTmpSaveUploadedFiles` / `SecUploadKeepFiles` (the path of the upload limit is unfuzzed). (Done: the fuzz crate builds the engine with `libxml2` only, so the collections are in memory and there is no HTTPS client.)
- **Size:** M.

### C12. The regression runner accepts more than it says
- **Where:** `crates/modsecurity/src/bin/regression_tests.rs` (`parser_error_matches`).
- **What:** `parser_error_matches` returns `true` for any produced error when the expected text mentions a syntax error. Checked: four tests take that path with an error that is not worded as a syntax error (three `id:` values in `action-id.json`, `SecUnicodeMapFile` in `issue-1941.json`), all four refusals of the right thing with a more specific message; there is no criterion for "from the syntax stage" short of listing our messages. Collections persist between the tests of one run (the file is a process singleton).
- **Done:** one `Verdict` enum; the `automake` mode and the removal of the LMDB file, which did nothing, are gone.
- **Left:** namespace the collection keys per test.

### C13. Sentinels and flag-encoded state in the multipart parser
- **Multipart:** `value_offset` and `FilePart::offset` use 0 as "not set"; `unmatched_boundary: u8` holds 1 or 2 (the value of `MULTIPART_UNMATCHED_BOUNDARY`); `MultipartPart` carries six filename fields for every form field. (`Uploads::file_limit` / `file_mode` are 0 when not set, which is also what `SecUploadFileLimit 0` means: left.)
- **Done:** `multipart::parse` takes the whole body (no `initialized`, `cleaned_up`, `Drop`); XML and JSON are functions with local state; `@rbl` has no `demands_password`.
- **Left, as its own step:** `process` still moves the body through a 4096-byte buffer one byte at a time, with the bookkeeping of a body that comes in pieces (`buf_offset`, `line_end_at_buffer_end`, the held-back carriage return). Splitting the body into lines in place would remove it; the limits tied to the buffer size (a header line, the pieces of part data in the debug log) must stay what `tests/data/multipart.trace` says.
- **Size:** M. **Behavior:** none.

### C18. Lower-value notes
- `crates/modsecurity-seclang/src/value.rs`: a second, hand-written longest-match engine emulating the flex patterns of the setting directives, beside the pest grammar (L).
- `crates/modsecurity-operators/src/rx.rs:63-73`: an `@rx` with a macro compiles its pattern, with JIT, for every value it is applied to; once per rule evaluation would do.
- `part.rs:261-263,314-318`: a duplicate part header is dropped from `MULTIPART_PART_HEADERS`, yet a folded line after it is appended to the first header of that name.

### Checked and found fine
`compat::json::parse` (iterative; name budgets bound growth), the multimap's index and erase fix-ups, `regex.rs` (subject padding, per-thread scratch, `search_all` advances), the LMDB wrapper's transaction and cursor lifetimes, the C API (`catch_panic` everywhere, fail-closed 500, `strdup`, null paths), multipart bounds and cursor arithmetic, the nginx context lifetime / `pool_move` / filter order / body-read accounting, `in_place::decode`, the seclang tree over pest, and the connector's rule-set merge (shares `Arc`s).

## Second pass, 2026-12-07 (behavior-neutral simplifications)

Three read-only passes over `master` at `ac76972`. Each item was checked
against the code by its reviewer; check it again before changing it.
Remove an item when it is done.

**Rule set, parser, logs, runners (`R`)**
- R3. `modsecurity-seclang` `parse_file` yields `(Option<Statement>, usize)`: the option is never `None` there and the offset is unused (`parser/build.rs:50-55`).
- R6. `audit_log/format.rs`: `native_index_line` and `native` push bytes field by field; the timestamp format is written twice; request headers cut their collection off by hand where `h.key()` does. The index line writes `REFERER` twice: keep it, or change it in its own commit.
- R7. `parser/build.rs`: `Rule::new` with six positional arguments three times; the invalid rule id message twice; `sec_default_action` extends defaults it just found empty.
- R8. `properties.rs` / `parser/settings.rs`: `upload_tmp_directory` is never set; `SecDataDir` is listed as ignored but is used; `config_xml_parse_xml_into_args_string(None)` is unreachable; `UnicodeMapHolder` alias.
- R9. Test runners: `enabled`/`capture`/ports as `i64`; `eval_transformation` returns a constant; `contains`, NUL truncation and the file-name expression repeated; `modsec-rules-check` uses `-1` and an empty string as "failed".
- R10. `rules_set/phases.rs`: `at_index` for one caller, `Vec<u64>` for ids, `amount_of_rules`.
- R11. `parser/driver.rs`: `has_default_actions(usize)`, `filename` falling back to `""`, `reference_name` with one caller.
- R12. `plan.rs:395-415`: `after_last_none` collects twice; `successors(.., next_in_chain)` written three times (a `Rule::chain()` iterator).
- R13. `analysis.rs`: a single-use `&dyn Fn` closure (`by`), "path is live" written twice, three names for the `skipAfter` marker.
- R14. `audit_log/writer`: `serial.rs` is two one-line functions; `write_index` has one caller; `SERIAL_AUDIT_LOG_BOUNDARY_LENGTH`.
- R15. `modsecurity-capi` `msc_get_*_body_length` go through `run` (the `&mut` path) for a read.
- Left: `save_if_relevant`'s `bool` (the alternative writes one debug line at three places).

**Engine core (`G`)**
- G1. `variables/multi.rs`: twelve resolution functions for one loop (wrapper, `_pick`, `Names` wrapper, each four times); `t: Option<&Transaction>` is always `Some` outside tests. M.
- G2. `LogParts` bitflags (C++ `LogMessageInfo` values, pinned by a test) for two call shapes; public Rust signature `RuleMessage::log`, used by the nginx connector.
- G3. `variables/rule.rs`: `find_in_chain(.., has_x).and_then(x)`; `Rule::has_severity`/`has_log_data`/`has_msg`, `Rule::log_data`/`msg`, `Msg::data`, `LogData::data` exist only for it.
- G4. `eval/sec_rule.rs:107-123` is a hand-inlined copy of `run_chained()` (documented as worth 0.4% of the instructions).
- G5. Unused or redundant: `Rule::is_sec_rule`, `Tag::tag`, the `timestamp` parameter of `with_id_and_time`, `allow_type_to_name` (the `Debug` names).
- G6. `transaction/request.rs:96-110`: `REQUEST_URI` path start through sentinel positions.
- G7. `wrapping_sub` in `sanitize.rs:345` (`checked_sub` falls into the same arm) and `variables/multi.rs:236` (needs a proof that no origin is smaller than the key); `arguments.rs:67-80` adds then subtracts the key length.
- G8. Comments: `instance.rs:197-204` (doc of `server_log` on `report_storage_failure`), `actions/context.rs:58-59`, `operators/operator.rs:272-274`, `server_id.rs:19-20`.
- G9. `eval/phase.rs:16-31`: the two `allow` early returns are one block.
- G10. `deny` and `drop` share their body; `actions/data/` holds one file; eight `with_rts` constructors where siblings have `new`.
- G11. `Rule` flag fields `contains_*_action` against accessors `has_*`.
- G12. `Collections::new` takes five `&dyn Collection` in an order different from `ModSecurity`'s fields.
- G13. `server_id.rs`: truncation to 254 bytes emulating `snprintf` (differs only for a 255-byte host name on macOS).
- G14. `regex_compile_error`/`regex_search_error` share their `MSC_PCRE_ERROR` steps; three identical `setvar` loops in `eval/actions.rs:53-64`; `let off` twice in `response.rs:94-98`; `Ctl { change }` one-field wrapper. (`*status as i32` in the debug log is a wording change.)

**Crates and connector (`S`)**
- S1. `PmFromFile` / `IpMatchFromFile` are delegating wrapper structs; `Pm::new` cannot fail; `IpSet::add_from_content`.
- S2. `VerifyCC::evaluate` duplicates `VerifyNumber::evaluate` (three differences to keep: no empty-literal guard, the name `verifyCC` in the search error, the extra level 9 line).
- S3. libxml2 wrapper: `PushParser::parse_chunk`/`well_formed`, `SaxParser::parse_chunk`/`well_formed` have no callers; `parse_chunk(.., terminate)` is always the final call; `SaxParser::finish` returns a raw `i32`.
- S4. `resolve_multi_matches` takes an empty key to mean "all"; two types named `TransactionVariables` (check whether `TX:` can have an empty key).
- S5. Collections: `compartment_key(.., Some(app))` seven times, never `None`; trait methods `store_or_update_first`/`del`/... against the binding's `set`/`remove`; `del_if_expired` repeats `expired`; `use_data_dir`.
- S6. Multipart copies the Content-Type header twice to read it once; `19` and `8` as lengths; the empty-boundary check twice.
- S7. `json.rs:192-214` `add_argument`: two copies of the same steps.
- S8. `@rbl`: an empty `Vec` for "nothing to query"; `service` duplicates `param.literal`.
- S9. Connector: `transaction_id` as a three-state raw pointer (`NGX_CONF_UNSET_PTR`); `module.rs:372` `unsafe` without `SAFETY`; `log::process_logging` one-line wrapper; `use` after the enum in `intervention.rs`.
- S10. `Regex::exec`'s `use_jit` is always `true`.
- S11. `Base64` unit struct as a namespace; four one-line transformation modules with needless `is_empty` guards.
- S12. Transformations: index chains where `starts_with` does; a dead write in `remove_comments.rs:28,31`; `inplace` plus a forwarding `transform`; `case.rs` (`make_ascii_lowercase`); `parity_7bit.rs:13`; `css_decode.rs:33-39` repeats `low_byte_of_code_point`; `remove_nulls::remove_if` is `retain`.
- S13. Operators: `ends_with`/`begins_with` length checks; `contains`/`within`; `validate_byte_range` `count`; `validate_url_encoding` arms; `new()` + `Default` for unit structs; `validate_utf8_encoding` deferred lets.
- S14. `url.rs` C names and a positional bool (`urldecode_nonstrict_inplace_ext(val, false)`); `normalize_path_inplace(value, win: bool)`.
- S15. `body/xml.rs`: `NodeData { has_child }`, `currpath`/`currval`, mutable result juggling in `read` (its order must stay).
- Nits: `VariableOrigin::new(length, offset)` against the `v<offset>,<length>` it prints; three copies of the hex digit table.

## Performance

Profiled at 89cc4d8 on the library benchmark (CRS 4.8, one pinned CPU,
aarch64 VM: `task-clock` sampling only, no hardware counters). Nothing
below was implemented, so every expected gain is an estimate from the
profile, not a measurement. The gains overlap and do not add up.

### Baseline and workload

| Scenario | mean | p50 | tx/s |
|---|---|---|---|
| upstream, PL1 | 177 µs | 176 µs | 5.5-5.6k |
| corpus, PL1 | 214 µs | 143 µs | 4.7k |
| corpus, PL4 | 348 µs | 229 µs | 2.9k |

One upstream transaction at PL1 (from the level-9 debug log):

- 365 rule evaluations, 984 operator runs on target values, 1,512 transformations (an earlier figure of 730 / 3,000 counted two transactions and "operator" lines differently).
- 687 of the operator runs are `@rx`, 89 `@lt`, 71 `@pmFromFile`.
- 85 rules match; 44 of them are `TX:DETECTION_PARANOIA_LEVEL @lt N` `skipAfter` rules. 236 rules are skipped by marker; 329 actions run.
- Target values are short: median 6 bytes, mean 15. 421 of the 984 values have an empty transformation chain.
- Corpus PL4 per transaction: 2,138 `@rx`, 131 `@pmFromFile`, 177 `@lt`.

### Where the time goes

Inclusive, % of request samples (JIT code cannot be unwound, so it is not inside any phase):

| What | upstream PL1 | corpus PL4 |
|---|---|---|
| Phase 2 (`msc_process_request_body`) | 42.4 | 56.1 |
| Phase 1 (`msc_process_request_headers`) | 24.5 | 16.2 |
| Response body / response headers | 9.3 / 3.2 | 4.0 / 2.4 |
| Transaction new + cleanup | 3.3 | 1.8 |
| Operators, with JIT (`@rx` alone) | 30.5 (20.7) | 31.4 (24.8) |
| Transformations (`Transformation::apply` alone) | 18.3 (11.3) | 22.1 (13.2) |
| malloc / realloc / free | 16.6 | 12.9 |
| Variable resolution (TX lookups alone) | about 11 (7.8) | (6.65) |
| `record_match` + `clear_matches` (`MATCHED_VAR*`) | 6.9 | 3.95 |
| Actions on a match (`setvar` 6.5) | 6.7 | 5.6 |
| `targets` + `removes_target` (ctl checks) | 4.7 | 4.45 |
| Macro expansion (`expand_with`) | 4.4 | 4.2 |
| Rule messages to the server log | - | 5.2 |
| Debug-level checks | 2.2 | 2.1 |

Top self-time symbols, upstream PL1: `RuleRun::run` 14.2, PCRE2 JIT code 12.2, `Transformation::apply` 9.5, libc allocator 11.7 (`malloc` 4.5, `_int_malloc` 3.1, `free` 4.2), TX map `find_before_node` 4.1, `Variable::evaluate` 3.3, aho-corasick 4.2, `memcpy` 2.4, `Rx::try_match` 2.2.

### Allocations per transaction

Exact counts from an `LD_PRELOAD` shim (`valgrind --tool=dhat` still crashes in rustix's vdso probing):

| Scenario | malloc | realloc | bytes |
|---|---|---|---|
| upstream, PL1 | about 2,180 | 141 | 163 KB |
| corpus, PL1 | 2,554 | 165 | 196 KB |
| corpus, PL4 | about 3,440 | 308 | 268 KB |

Sources, upstream (of 2,339 calls):

| Calls | Share | Source |
|---|---|---|
| 570 | 24% | `record_match` (`crates/modsecurity/src/variables/table.rs:225-231`): 95 matches x 6 allocations (two `MultiVariable::set`, each an `Arc<Inner>`, a data `Vec` and `key.to_vec()`, `multi.rs:84,101-106`) |
| ~435 | 19% | TX values built as `VariableValue` (`crates/modsecurity-collections/src/transaction.rs:58`): 132 TX targets x 2, and 57 macro expansions x 3 (`run_time_string.rs:106-110`) |
| ~250 | 11% | `setvar` and its expansions (`crates/modsecurity/src/actions/set_var.rs:44,51,97`) |
| 160 | 7% | `tag` on matched rules (`crates/modsecurity/src/actions/context.rs:42,70`) |
| 154 | 6.6% | `t:utf8toUnicode`: a 4 x len + 1 buffer per call (`utf8_to_unicode.rs:26`) |
| ~130 | 5.6% | `&VAR` counts (`crates/modsecurity/src/variables/variable.rs:235-239`) |
| 122 | 5% | transformation buffers (`crates/modsecurity/src/eval/rule.rs:94,97,104,112`) |
| ~80 | 3% | match reference text (`sec_rule.rs:58`, `operators/operator.rs:202`) |
| ~60 | 3% | regex: padded subject copy and captures (`native/src/regex.rs:127,435`) |
| 47 | 2% | the `skipAfter` marker `String` (`crates/modsecurity/src/actions/context.rs:127`) |

### Proposals, by expected gain (upstream PL1 / corpus PL4)

**P1. Skip transformations that cannot change the value.** *Done* (`modsecurity_transformations::Classes`; measured 11-16%, see REFACTORING.md). Left of it: an untransformed value is still copied into the rule's buffer before the operator sees it (no allocation; not measured alone).

**P2. Record `MATCHED_VAR*` only when something reads it.** *5-6% / 3%, and 24% of the allocations. Size M, risk medium.*
- Evidence: `record_match` + `clear_matches` is 6.9%; set at `crates/modsecurity/src/eval/sec_rule.rs:67` and cleared after every top-level rule (`crates/modsecurity/src/eval/phase.rs:76-77`), so only the rule's own chain and actions can read it. The 44 paranoia `skipAfter` rules never do.
- Change: a plan-time flag on `Link`: does the rule, its chain or its actions mention `MATCHED_VAR`, `MATCHED_VARS`, `MATCHED_VAR_NAME`, `MATCHED_VARS_NAMES` (macros in operator parameters, `msg`, `logdata`, `setvar`, chained targets; a Lua rule in the chain counts as a reader).

**P3. TX lookups without building a `VariableValue`; a cheaper key compare.** *(a) 2-3%, (a)+(b) 4-6%. (a) S, low risk; (b) M.*
- Evidence: TX resolution 7.8%; 2.9% is a byte-wise `eq_ignore_ascii_case` (`crates/modsecurity-compat/src/unordered_multimap.rs:431`) and 1.4% the hash loop (`:417`); about 435 allocations. `%{tx.x}` builds a `Vec<VariableValue>` and a `VariableValue` just to copy bytes out (`crates/modsecurity/src/run_time_string.rs:105-110`).
- Change: (a) macros and `setvar` read `tx.get()` and append directly; compare exactly first, then ignoring case. (b) TX names known at load (targets, macros, `setvar`) become slot indices.

**P4. Per-rule pre-check for `ctl:ruleRemoveTarget*`.** *3-4%. Size S, risk low.*
- Evidence: `targets` + `removes_target` is 4.7% (`crates/modsecurity/src/eval/sec_rule.rs:39,146-151`, `crates/modsecurity/src/transaction/ctl.rs:66-74`). CRS rule 941010 runs `ctl:ruleRemoveTargetByTag=xss-perf-disable;REQUEST_FILENAME` on ordinary requests; from then on every later rule compares each target name and each value's key with the list.
- Change: once per rule, find the ctl entries that apply to it (by id or tag); when none do, skip the per-target and per-value checks.

**P5. `t:utf8toUnicode` fast path.** *Done with P1*: the transformation does not run on a value that is ASCII without a NUL.

**P6. Keep the debug level in the transaction.** *About 2%. Size S, no risk.* Every `ms_dbg!` goes through `Box<dyn DebugLog>` and two virtual calls (`crates/modsecurity/src/transaction.rs:397-399`, `crates/modsecurity/src/debug_log.rs:32`), about 5,000 times per transaction.

**P7. Skip `@rx` when the value is shorter than the pattern's minimum length.** *Done* (`Regex::too_short`; measured 6-8%, see REFACTORING.md).

**P8. `setvar` and macro expansion without temporaries.** *2-3% (shared with P3a). Size S-M.* `set_var.rs:44` `into_owned`, `:51` `name().to_vec()` for a static name, `:97` `to_string`; the stored `Vec` is replaced, not reused; a fresh `Vec` per expansion (`run_time_string.rs:101-106`).

**P9. `@pmFromFile`.** *1.5-3% / 1%. Size S.* 71 calls per transaction on about 21 bytes, mostly in aho-corasick's contiguous NFA (`crates/modsecurity-operators/src/pm.rs:85-89`; up to 2,201 phrases). Return early when the input is shorter than the shortest phrase (free); a DFA up to a size bound costs memory and load time, not measured.

**P10. Tags and the match reference only as needed.** *1-1.5%. Size S.* `tag` allocates 160 times per transaction for rules that are mostly `nolog`; borrow literal tags, and write the reference straight into the message.

**P11. `&VAR` counts without materialising values.** *About 1%. Size S.* A `count()` per source.

**P12. Jump to the marker instead of walking to it.** *1-1.5%. Size S-M.* 236 steps per transaction are skipped one at a time with a string compare (`crates/modsecurity/src/eval/phase.rs:33-48`); the plan can map a marker to its step index per phase (keep the walk at debug level 9, for the "Skipped rule" lines).

**P13. One allocation per `VariableValue`** (after P2 and P3). *About 1%. Size M.* Each value is an `Arc<Inner>` plus a data `Vec` (`variable_value.rs:40-55`).

**P14. A shared literal prefilter for `@rx`** (a direction, not measured). After P7, `@rx` is still about 20% of the time on short values that almost never match. Required literals per regex, extracted conservatively at load and tested in one multi-pattern pass per value. Gain unknown, bounded by the `@rx` share; risk high (the extraction must agree with PCRE2). Size L.

**Together.** P2, P3, P5, P8, P10 and P11 remove about 1,700 of the 2,339 allocations per transaction. P1-P12 touch about a third of the request time: an estimated 20-30% more throughput at PL1, to be confirmed with the interleaved benchmark. Alternative allocators (measured earlier: snmalloc and jemalloc 9-12% in the library) help less once the allocation count is down.

### Not measured
Any gain (no source edits); cache and branch misses; JIT time per phase or rule; the cost of the short rejected regex calls (P7); memory and load time of an aho-corasick DFA (P9); nginx, x86-64 and multi-threaded runs. The no-op rate of transformations and the minimum-length figures come from the upstream request only. Profiles are single runs on a machine that was not idle. Artifacts: `target/prof2/` (not versioned).

## Upstream issues

The open issues of `owasp-modsecurity/ModSecurity` (238, "#N" below) and
`owasp-modsecurity/ModSecurity-nginx` (45, "nginx-N"), read on 2026-12-01
and checked against this code. All titles were triaged; about 95 issues
were checked against the code, 30 of them with a throwaway regression
case ("tested"). None of the fixes proposed here was run against the
upstream suites or CRS.

### U1. Upstream bugs this code still has

**Detection gaps (fixing strengthens detection)**

- **#3766 `SecDefaultAction` also applies to rules of its phase defined before it.** Tested. `Link::compile` reads the phase's final default actions for every rule (`crates/modsecurity/src/rules_set/plan.rs:161-162`, transformations at `:180-183`). Fix: snapshot the defaults on the rule at load. Size M. Changes behavior both ways (an earlier `block` stops taking a later `deny`): owner's decision.
- **#2970 `@verifySSN` refuses area numbers above 740.** *Blocked by an upstream test:* `operators/verifyssn.json` expects `800-57-8065` not to match. Accepting 740-799 only would pass it: owner's decision.

**False positives and wrong values**

- **#3782 Multipart: RFC-legal padding after the boundary is refused.** Tested: `--abc \r\n` gives "Invalid boundary" (`multipart/mod.rs:472-478`). Relaxes a strict check: owner's decision. Size S.
- **#3694 `DURATION`** is the elapsed time on the monotonic clock (done), still in seconds with six decimals: `issue-1725.json` expects `0.[0-9]+`, and upstream means to move to whole microseconds. The unit is the owner's decision.

**Logging**

- **#2672 `chain` + `multiMatch` logs matches of a chain that fails.** *Blocked by CRS:* its `nginx-overrides.yaml` expects the bug (942131-3, -5, -7: "v3 log bug, the first part of the chain always produces a log"). A patch exists; with it those three overrides must go. Today a `multiMatch,nolog` rule also logs every match; the same patch fixes it. Owner's decision.
- **#3204, #2512 Only the last matching target of a rule is logged**, while scores add per target (`crates/modsecurity/src/eval/sec_rule.rs:56-72`). Size M; high value for CRS tuning.
- **#3180, #2698** are done (two switches), except that `noauditlog` without a `log` anywhere still logs nowhere: CRS's `nginx-overrides.yaml` expects that for 980170.
- **#2684, #3109 Audit log parts J and K are a header and nothing** (part I is done; D and G are reserved). J needs a record per uploaded file from the multipart parser; K needs the rules to keep their text and the transaction to record every match. Size M each.
- **#2340 No time zone in the JSON audit log's `time_stamp`.** *Blocked by an upstream test:* `auditlog.json` fixes the form of `time_stamp` up to the closing quote. A sibling key (`time_zone`) would pass: owner's decision.
- **#3554 A negated operator is logged without its `!`.** *Blocked by an upstream test:* `operator-rx.json` expects ``Operator `Rx'`` for a negated rule. Showing the negation elsewhere in the line is a wording decision.

**Resources and storage**

- **#3022, #2273, nginx-343 With `SecRequestBodyAccess Off` the body is still read and kept** (no longer parsed or logged; `crates/modsecurity/src/transaction.rs:263`, `connectors/nginx/src/access.rs:131-158`). Size M.
- **#3325 `t:hexDecode` accepts bad input:** kept, because the unit suite expects `0z` -> `#`.

### U2. Open upstream, already fixed here

#3772, #3609 (exclusions case sensitive); #3750, #3252 (`\"` in operator parameters); #3742, #3733, #3735 (`%{RULE.*}`); #3741 (misspelled operator read as a prefix); #3740 part 2 (`t:lowercasefoo`); #3731, #3737 part 1 (Lua return value, Lua stack crash); #3708 (a pointer printed for an action name); #3695 (multipart data after the final boundary in a later chunk); #3563 (libxml2 writing to stderr); #3588, #2192, #3584 (`@ipMatch` lists); #3402 (audit log after a merge); #3053 (`ctl:ruleRemoveById` and SecAction); #3039 (regex keys of persistent collections); #2306 (non-atomic counters); #2145 (a bare `%`); #2041 (GeoIP after reload); #2400 ("Rule id: 0 is duplicated"); #2932 (a removed target is still transformed); #2766 (`SecUploadFileLimit` exclusive); #3138, #3054, #3215 (thread safety of the parser and the in-memory collections); #3308 (YAJL); #731 (GeoIP IPv6); #1509 (`htmlEntityDecode`); #1139 (another storage backend: redb); #3295 (`@rx` flags: the `regex-dollar-endonly` feature); nginx-365 (the quote in the component signature); nginx-409 (SIGSEGV with `error_page 413`); nginx-363 (`auth_request`).

### U3. Feature requests worth considering

- **#3505, #911, #717, #2432, #716 Regex (and macro) targets in `ctl:ruleRemoveTargetById/ByTag`.** `crates/modsecurity/src/transaction/ctl.rs:66-74` compares names only; the plan already has regex exclusions for `SecRuleUpdateTarget*` (`plan.rs:205-210`). Size M. High value for CRS exclusions on JSON arrays.
- **#3330, #1933 `ctl:requestBodyLimit`, `ctl:requestBodyNoFilesLimit`, `ctl:responseBodyLimit`.** Size M. Needed by the CRS Nextcloud plugin.
- **#3678, #2565 libxml2's parse error in `REQBODY_ERROR_MSG`** (`crates/modsecurity-body/src/xml.rs:284-320` returns a fixed text). Size S.
- **#1968, nginx-121, nginx-351 Reopen the audit and debug logs** (logrotate with USR1). Size M; a new Rust API, and a C API addition would need approval.
- **#3297 Id ranges for `SecRuleUpdateActionById`; #2508 chain offsets for `SecRuleUpdateTargetById`.** Size S each.
- **#3701 `\u` / `\U` in `t:escapeSeqDecode`.** Size S.
- **#3465 `@rbl` captures the DNS answer.** Size S.
- **#1944 `deprecatevar` (rate limiting):** "not yet supported" (`crates/modsecurity/src/actions/seclang.rs:172`). Size M.
- **#3501 The `ARGS_RAW` family.** Size M; depends on CRS adopting it.
- **#2054 The JSON audit log lacks the "Access denied" description; #3569 chained rules in the match message; #2281 a load-time warning for `@eq` with a non-number.** Size S-M.
- Not worth it here: #3347 (GBK JSON), #2645 (gRPC), #2506 (journald), #2167, #1996 (RE2), #2590 (WASM), #828 (`@rsub`).

### U4. nginx connector issues

**Apply here**
- **nginx-401** HTTP/3: no `Host` header is synthesized for the rules. Not done: HTTP/2 already has one; the same state under HTTP/1.0 (absolute URI, no `Host`) must keep matching "missing Host" rules, so a fix is for HTTP/3 only, which the test nginx cannot run.
- **nginx-412** `modsecurity_transaction_id` accepts extra arguments (`module.rs:284`): a directive change, owner's approval.
- **nginx-407** The headers of a 103 Early Hints response bypass phase 3. Not tested; low severity.
- **nginx-343, nginx-206** Skip body inspection / do not buffer the response (see #3022).
- **nginx-246** An XML body above libxml2's lookup limit: likely, the body is given in one chunk (`crates/modsecurity-body/src/xml.rs:379`). Not tested.
- Features: **nginx-205** configurable log level (fixed at `module.rs:396`), **nginx-341** PROXY protocol client address, **nginx-251** gzip request bodies.
- **nginx-254, #3357** A phase 4 block cannot change the status once the headers are sent; here the connection is closed mid-body. The limitation stands.

**Not verified:** nginx-182, nginx-331, nginx-292, nginx-227, nginx-234, nginx-400 (precedence of `modsecurity_rules` vs `modsecurity_rules_file`; see E2), #2816, #3038, #3037, #947, #902, #3587 / #3586 (SQLi bypass studies at the rule-set level).

