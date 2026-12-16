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

5. Test hooks out of production code (C8, C7); CI gates for the fuzz regressions and the C ABI (C11).

**Performance** (see "Proposals" and "State on 2026-12-08" below)

The profile is flat, so the gain was in many small items. Done and
measured: skipping transformations that cannot change a value (P1,
11-16%), skipping `@rx` on values shorter than the pattern (P7, 6-8%),
and the batch of 2026-12-08 (the kinds of a value's bytes read once,
`MATCHED_VAR*` built on a read, fewer temporaries: 7-11%). What is left
is the layout of a rule's data and a literal prefilter for `@rx` (P14).

**Decisions for the owner** (behavior or detection changes): E2 (which
configuration wins for the audit log in a merge), U1 #3766 (a
`SecDefaultAction` applying to earlier rules), #3610 and #3782 (multipart
strictness).

## Engine design and readability (`crates/modsecurity/src/`)

Read from the code; none of these was checked against the test suites, so
"behavior: none" means "as far as the code shows".

### E1. Settings keep "not set" into the request path; defaults live at the use sites
- **Where:** `crates/modsecurity/src/rules_set/properties.rs` (`settings!`).
- **Done:** the rule engine (`Transaction::rule_engine()` owns the default), the unicode map (`Option<ConfigUnicodeMap>`, `load` returns it), the mime types (`Option<MimeTypes>`).
- **Looked at, left:** the `Option` is what a merge needs (a location that says nothing inherits), and each of these is resolved in one or two places: booleans with different defaults read raw (`response_body_access != Some(true)`, `request_body_access == Some(false)`, `xml_external_entity == Some(true)`), each in one accessor already; limits are `Option` plus a 0 sentinel (`request_body_limit.unwrap_or(0)` then `limit == 0 ||`), where 0 is also what the directive's `0` means.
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
- (Done: the `body` fuzz target also runs with saved uploads and `SecUploadFileLimit 2`.) (Done: the fuzz crate builds the engine with `libxml2` only, so the collections are in memory and there is no HTTPS client.)
- **Size:** M.

### C12. The regression runner accepts more than it says
- **Where:** `crates/modsecurity/src/bin/regression_tests.rs` (`parser_error_matches`).
- **What:** `parser_error_matches` returns `true` for any produced error when the expected text mentions a syntax error. Checked: four tests take that path with an error that is not worded as a syntax error (three `id:` values in `action-id.json`, `SecUnicodeMapFile` in `issue-1941.json`), all four refusals of the right thing with a more specific message; there is no criterion for "from the syntax stage" short of listing our messages. With LMDB or redb the collections persist between the tests of one run (the file is a process singleton).
- **Done:** one `Verdict` enum; the `automake` mode and the removal of the LMDB file, which did nothing, are gone.
- **Looked at, left:** collections only outlive a test in the LMDB / redb builds (each test has its own `ModSecurity`, and the in-memory store with it). Namespacing by `SecWebAppId` would collide with the tests that set it or read `WEBAPPID`.

### C13. Sentinels and flag-encoded state in the multipart parser
- **Multipart:** `value_offset` and `FilePart::offset` use 0 as "not set"; `unmatched_boundary: u8` holds 1 or 2 (the value of `MULTIPART_UNMATCHED_BOUNDARY`) (Done 2026-12-14: the `Unmatched` enum); (Done: the texts of a part and their offsets are `Located` pairs, and `MultipartPart` derives `Default`.) (`Uploads::file_limit` / `file_mode` are 0 when not set, which is also what `SecUploadFileLimit 0` means: left.)
- **Done:** `multipart::parse` takes the whole body (no `initialized`, `cleaned_up`, `Drop`); XML and JSON are functions with local state; `@rbl` has no `demands_password`.
- **Done:** the body is split into pieces in place (`next_piece`): no buffer, no byte-at-a-time loop, no `LineEnd` state. The pieces are the ones the buffer gave, so the limits tied to its size are unchanged.
- **Noticed, kept (read from the code, not reproduced):** when saving an upload fails on a line that is the final boundary where data should begin (`--B--` right after the part headers), the end of the body takes what is left of that line as a final boundary without a line break, and reports the parts instead of "Final boundary missing". A change would be its own commit.
- **Left:** `buf_offset` moves back by the length of the held-back line break whenever data without a line break follows; the trace pins the offsets.
- **Size:** M. **Behavior:** none.

### C18. Lower-value notes
- `crates/modsecurity-seclang/src/value.rs`: a second, hand-written longest-match engine emulating the flex patterns of the setting directives, beside the pest grammar (L).
- `crates/modsecurity-operators/src/rx.rs:63-73`: an `@rx` with a macro compiles its pattern, with JIT, for every value it is applied to. Looked at, left: the expansion can differ from one value to the next (`%{TX.1}`, `%{MATCHED_VAR}`), so it would be a cache keyed by the expanded pattern and shared between threads; CRS has no `@rx` with a macro.
- Done (2026-12-11): a duplicate part header ends the parsing with an error, as in the C++ library after 3.0.17 (it was dropped from `MULTIPART_PART_HEADERS`, and a folded line after it was appended to the first header of that name).

### Checked and found fine
`compat::json::parse` (iterative; name budgets bound growth), the multimap's index and erase fix-ups, `regex.rs` (subject padding, per-thread scratch, `search_all` advances), the LMDB wrapper's transaction and cursor lifetimes, the C API (`catch_panic` everywhere, fail-closed 500, `strdup`, null paths), multipart bounds and cursor arithmetic, the nginx context lifetime / `pool_move` / filter order / body-read accounting, `in_place::decode`, the seclang tree over pest, and the connector's rule-set merge (shares `Arc`s).

## Second pass, 2026-12-07 (behavior-neutral simplifications)

Three read-only passes over `master` at `ac76972`. Each item was checked
against the code by its reviewer; check it again before changing it.
Remove an item when it is done.

**Rule set, parser, logs, runners (`R`)**
- Left: `save_if_relevant`'s `bool` (the alternative writes one debug line at three places).

**Engine core (`G`)**
- G7. `wrapping_sub` in `variables/multi.rs` `translate` (needs a proof that no origin is smaller than the key; its own test uses such origins).
- G13. `server_id.rs`: truncation to 254 bytes emulating `snprintf` (differs only for a 255-byte host name on macOS).
- G14. Looked at, left: three identical `setvar` loops in `eval/actions.rs:53-64` (the element types differ); `Ctl { change }` one-field wrapper. (`*status as i32` in the debug log is a wording change.)

**Crates and connector (`S`)**
- S2. `VerifyCC::evaluate` duplicates `VerifyNumber::evaluate`. Looked at, left: three differences (no empty-literal guard, the name `verifyCC` in the search error, an extra level 9 line) would become conditions of the shared body.
- S7. `json.rs:192-214` `add_argument`: two copies of the same steps. Looked at, left: one path would rely on `push_current_key` and `count_array_element` doing nothing in the other kind of container.

## Performance

Profiled at 89cc4d8 on the library benchmark (CRS 4.8, one pinned CPU,
aarch64 VM: `task-clock` sampling only, no hardware counters). The
tables are from that profile, before any of the proposals; each proposal
below says what became of it, and "State on 2026-12-08" at the end of
the proposals has the current figures.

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

**P2. `MATCHED_VAR*` built only when something reads it.** *Done* (`variables::matches::Matches`; measured 2-3%): a match is written into reused buffers and the four variables are built from them on a read, so no analysis of who reads them was needed.

**P3. TX lookups without building a `VariableValue`.** *(a) done differently:* `TxVariables` keeps each variable as the `VariableValue` a rule reads, so a `TX:name` target shares it (fewer allocations, throughput unchanged by itself). Comparing names without case in place of the lowercased key each variable keeps was 2-3% slower and was left out. (b), slot indices for the TX names known at load, was not tried.

**P4. Per-rule pre-check for `ctl:ruleRemoveTarget*`.** *Not done: nothing to gain now.* `removes_target` compares the name first (a length check in most cases) and looks at the rule's id or tags only when it is the same; a pre-check per rule would cost as much as the checks it saves.

**P5. `t:utf8toUnicode` fast path.** *Done with P1*: the transformation does not run on a value that is ASCII without a NUL.

**P6. Keep the debug level in the transaction.** *Not done: nothing to gain now.* The level check is about 0.5% of the samples (`debug_log.rs:83`).

**P7. Skip `@rx` when the value is shorter than the pattern's minimum length.** *Done* (`Regex::too_short`; measured 6-8%, see REFACTORING.md).

**P8. `setvar` and macro expansion without temporaries.** *Done* for `setvar` (it keeps what the expansion borrows, and TX takes slices). Left: an expansion still builds a list of values and a `VariableValue` to read the first one (about 110 allocations per transaction).

**P9. `@pmFromFile`.** *Measured, no gain:* returning early for an input shorter than the shortest phrase changed nothing measurable (the automaton already rejects those quickly). A DFA was not tried.

**P10. Tags and the match reference only as needed.** *The reference is done* (offsets and origins are written into it directly). Tags are left: 28 allocations per transaction now, and borrowing a literal tag needs the rule's lifetime in `Action::evaluate`.

**P11. `&VAR` counts without materialising values.** *Not done:* about 9 allocations per transaction now.

**P12. Jump to the marker instead of walking to it.** *Not done:* the walk is 0.4% of the samples since the plan folds the rules that always match. The marker itself is shared now (an `Arc<str>`), not copied at every `skipAfter`.

**P13. One allocation per `VariableValue`** (after P2 and P3). *About 1%. Size M.* Each value is an `Arc<Inner>` plus a data `Vec` (`variable_value.rs:40-55`).

**P14. A shared literal prefilter for `@rx`** (a direction, not measured). After P7, `@rx` is still about 20% of the time on short values that almost never match. Required literals per regex, extracted conservatively at load and tested in one multi-pattern pass per value. Gain unknown, bounded by the `@rx` share; risk high (the extraction must agree with PCRE2). Size L.

**State on 2026-12-08** (after the items above; `valgrind --tool=dhat` works now): about 757 allocations per upstream transaction, from 2,339 when this was profiled and 1,164 before the last batch. That batch measured 11.5% / 6.6% / 7.6% more throughput (upstream / corpus PL1 / corpus PL4). What allocates now: TX variables as they are first set (about 175: the value, its buffer and the lowercased key, for some 58 variables), macro expansion (about 130), the single valued variables as they are first set (60), request headers (about 50), transformation buffers of chained rules and `multiMatch` (about 70), tags (28). The profile's largest entry is `RuleRun::run` itself (17%), a fifth of it waiting for the memory of the rule's targets: the next step there is the layout of a rule's data (P3b, a rule's targets next to each other), not another temporary.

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
- **#3554 A negated operator is logged without its `!`.** *Blocked by an upstream test:* `operator-rx.json` expects ``Operator `Rx'`` for a negated rule. Showing the negation elsewhere in the line is a wording decision.

**Resources and storage**

- **#3022, #2273, nginx-343 With `SecRequestBodyAccess Off` the body is still read and kept** (no longer parsed or logged; `crates/modsecurity/src/transaction.rs:263`, `connectors/nginx/src/access.rs:131-158`). Size M.
- **#3325 `t:hexDecode` accepts bad input:** kept, because the unit suite expects `0z` -> `#`.

### U2. Open upstream, already fixed here

#3772, #3609 (exclusions case sensitive); #3750, #3252 (`\"` in operator parameters); #3742, #3733, #3735 (`%{RULE.*}`); #3741 (misspelled operator read as a prefix); #3740 part 2 (`t:lowercasefoo`); #3731, #3737 part 1 (Lua return value, Lua stack crash); #3708 (a pointer printed for an action name); #3695 (multipart data after the final boundary in a later chunk); #3563 (libxml2 writing to stderr); #3588, #2192, #3584 (`@ipMatch` lists); #3402 (audit log after a merge); #3053 (`ctl:ruleRemoveById` and SecAction); #3039 (regex keys of persistent collections); #2306 (non-atomic counters); #2145 (a bare `%`); #2041 (GeoIP after reload); #2400 ("Rule id: 0 is duplicated"); #2932 (a removed target is still transformed); #2766 (`SecUploadFileLimit` exclusive); #3138, #3054, #3215 (thread safety of the parser and the in-memory collections); #3308 (YAJL); #731 (GeoIP IPv6); #1509 (`htmlEntityDecode`); #1139 (another storage backend: redb); #3295 (`@rx` flags: the `regex-dollar-endonly` feature); nginx-365 (the quote in the component signature); nginx-409 (SIGSEGV with `error_page 413`); nginx-363 (`auth_request`); #2340 (the JSON audit log's time with its zone: `time_stamp` in UTC, ISO 8601).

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
- (Done: **nginx-401**, HTTP/3: the `:authority` is the `Host` header the rules see; `connectors/nginx/MIGRATION.md`, `test/nginx/http3.sh`.)
- (Done: **nginx-412**, `modsecurity_transaction_id` takes one argument, with the other fixes of the C module's master of 2026-11-20 to 2026-12-10; `connectors/nginx/MIGRATION.md`, "Fixes of the C module after 1.0.4".)
- **nginx-407** The headers of a 103 Early Hints response bypass phase 3. Not tested; low severity.
- **nginx-343, nginx-206** Skip body inspection / do not buffer the response (see #3022).
- **nginx-246** An XML body above libxml2's lookup limit: likely, the body is given in one chunk (`crates/modsecurity-body/src/xml.rs:379`). Not tested.
- Features: **nginx-205** configurable log level (fixed at `module.rs:396`), **nginx-341** PROXY protocol client address, **nginx-251** gzip request bodies.
- (Done: **nginx-254, #3357**, a phase 4 block gives its status: a response whose body is inspected is held until phase 4 has run; S1 below.)

**Not verified:** nginx-182, nginx-331, nginx-292, nginx-227, nginx-234, nginx-400 (precedence of `modsecurity_rules` vs `modsecurity_rules_file`; see E2), #2816, #3038, #3037, #947, #902, #3587 / #3586 (SQLi bypass studies at the rule-set level).

## Stability pass, 2026-12-10 (the nginx connector under load)

How it was made: `test/nginx/stress.sh` (clients that check every answer,
next to clients that break the protocol, then the same during reloads) on
nginx 1.28.0 and 1.30.9, under valgrind and with nginx's pool debugging;
a soak of 1.27 million requests against CRS; 40 reloads with CRS loaded; a
log rotation; a broken rules file on reload; an audit log on a full disk.
What was found and fixed is in `MIGRATION.md` and
`connectors/nginx/MIGRATION.md` (a phase 3 deny said keep-alive on a
connection nginx closes; an alert per phase 4 deny; logs not reopened
after a rotation; a failed audit log write reported nowhere).

### S1. A phase 4 deny does not block a response that comes in pieces

The response body is passed on as it arrives, so the rules of phase 4 run
when the head and most of the body are out. Measured: a proxied response
of 10 KB or more with a match reaches the client whole with status 200
(HTTP/1.1 and HTTP/2); a response in one buffer (a small file, a cache
hit) is replaced by a closed connection with no response; a larger file
is cut short. The deny is logged in every case. The C module does the
same.

Wider than first measured (`test/nginx/bypass.sh`, 2026-12-11): the size
is not what decides, but whether the body and its end come to the filter
in one call. A proxied response of 40 bytes reaches the client whole,
refused text included, over HTTP/2, on the first request of a cached URL
and with `proxy_buffering off`. So a rule of phase 4 with `deny` protects
a site served over HTTP/2 from nothing.

**Done (2026-12-11):** a response whose body the rules inspect is held
(head and body, up to `SecResponseBodyLimit`) until phase 4 has run, then
sent as it was, or the intervention is the response (a real 403). No
directive. `connectors/nginx/MIGRATION.md`, "A response whose body the
rules inspect is held until they have". Left: a phase 4 deny of a
response whose body is *not* inspected still cuts the connection, and
over HTTP/3 nginx resets the stream after the 403.

### S5. The ways around (2026-12-11)

`test/nginx/bypass.sh`: 173 checks of "a request the rules deny never
reaches the backend, a response they deny never reaches the client",
over the directives of nginx that route a request or build a response.
Three ways around found and closed (`connectors/nginx/MIGRATION.md`,
"Ways around that are closed"): an intervention was not applied while
nginx served an `error_page`; a `Range` request cut a refused text in
pieces before the rules saw it; `post_action` sent a denied request to
its backend. Left, and listed in the test as known: the `return`
directive (S1 in six forms was, until the response was held). Not covered: FastCGI, uwsgi, gRPC and SCGI
backends (the proxy module stands for them), the stream module, `slice`,
`auth_request` with a body, HTTP/3 (`http3.sh` has its own cases), and a
`206` a backend makes itself.

### S2. Checked and found fine

- Memory: no error under valgrind on either nginx; the worker's RSS is
  constant over 1.27 million requests (22,664 kB); the master grows from
  19 MB to 49 MB in the first 5 reloads with CRS and stays there.
- A subrequest (`auth_request`, `mirror`, SSI, `add_before_body`) gets no
  transaction of its own: nginx skips the access phase for it.
- A rules file that does not parse fails the reload with the parser's
  message; the old workers keep serving.
- No request body or upload is left on disk after clients that leave half
  way; nginx quits cleanly afterwards (no request is held).

### S4. Persistent collections under load (2026-12-10)

Fixed: the sweep of a large file and LMDB's reserve (`REFACTORING.md`,
"Stored collections are swept a part at a time"). Open:

- **Every write to a redb collection waits for the disk.** Done for
  LMDB (`MIGRATION.md`: the file does not wait for the disk and is good
  for one boot). redb flushes at each commit, in the nginx worker: 144
  requests a second with a counter per client, where LMDB now does
  33,000. redb refuses commits without a flush in the mode that lets
  several processes write one file.
- (Done: **in one rule, `setvar` ran before `initcol`** and counted
  every client under the empty key. The actions that name a record run
  first, on the match of their rule; `MIGRATION.md`.)
- (Done: **a record without `expirevar` was never deleted**, and the
  file filled. `SecCollectionTimeout`, an hour when not set, as in
  ModSecurity v2 but per variable; `MIGRATION.md`.)
- **A location that answers in the rewrite phase is not inspected.**
  `return 200 ...` (and `rewrite ... redirect`) answer before the access
  phase, where the connector runs: no rule sees the request. As in the C
  module.

### S3. Not covered

(Done: the smoke and stress tests run in CI, in an nginx that
`test/nginx/build.sh` builds; not yet seen to pass on GitHub. Done:
HTTP/3, `test/nginx/http3.sh` with a client in Python, also in CI.)

Unit tests of the connector were looked at and left: what it has that
does not touch an nginx structure is a few lines (`next_step`,
`rule_ids`, `merge_value`), and a test binary of the module does not
link without nginx. The tests through nginx cover it.

(Done, 2026-12-16: the Docker image as built by Docker. Its nginx is the
official one since the fingerprint module of this repository took the
place of nginx-ssl-fingerprint; it was built and passes its smoke test.)

## Review of 2026-12-13 (readability, design, cleanliness)

How it was made: five readers at `db2c781`, each of one part, reading
and running nothing (the connector and the collections; the OpenAPI
crate, new that day; the engine in two halves; the other crates).
What a reader reported was read again, and a bug was reproduced by a
test, before anything was changed. Not read: `variables/`,
`inspection.rs`, `middleware.rs`, `http_support.rs`, `libinjection`, the
test modules, `fuzz/`, the scripts of `test/` (except `bypass.py`).

**Done** (branch `quality-13`; behavior changes in `MIGRATION.md` or, for
the OpenAPI crate, in their commit):

- Bugs, each reproduced by its test: an `Include` of a file with a space
  or a parenthesis in its name loaded nothing, without an error; the log
  line of a block had no `msg`, `data` or `severity` for a rule made to
  block by `SecRuleUpdateActionById`; generated transaction ids collided
  (one pair every three minutes at 1,000 requests a second).
- OpenAPI: a property named like a schema keyword (`nullable`, `default`,
  `enum`) was dropped or not rewritten; `%+A` was a percent-escape; a `+`
  in a form value was a reserved character; only the first header or
  cookie of a name was validated.
- Connector: names, and three pieces of logic written once.
- Dead code and stale comments (one commit).

### R1. Bugs and gaps that are open

- **A sealing failure of the audit log encryption writes an empty entry
  and reports it saved.** `audit_log/format.rs:244-282`: the error leaves
  `json_entry` through a captured variable and the entry becomes
  `Vec::new()`, which the writers write (an empty file and an index line
  in the concurrent log). Make `format::entry`/`json` return a `Result`
  (`seal_entry(..) -> Result<SealedEntry, String>`, then an infallible
  write), so that "Cannot save the audit log" reports it.
- **A panic in a libxml2 callback aborts the process.**
  `modsecurity-native/src/libxml2.rs:335-351, 486-524`: the `extern "C"`
  trampolines call the caller's Rust (the SAX handler, the log closures)
  and a panic at the edge of an `extern "C"` function aborts, outside of
  what `catch_panic` of the C API and of the connector promise. No
  reachable panic was found. `catch_unwind` in each trampoline, stop the
  parser, `resume_unwind` after the libxml2 call.
- **The origins of the cookies after a cookie without `=` are off.**
  `transaction/request.rs:159-191` counts `len + 2` for such a cookie:
  the `v<offset>,<len>` of every later cookie is one too far.
  `sanitize::cookies` (`sanitize.rs:237-263`) has the same parsing,
  right: one function for both.
- **(fixed 2026-12-15) `MULTIPART_FILE_LIMIT_EXCEEDED` is computed and
  never set.** It is 1 for a body over the limit (MIGRATION.md).
- **A body with a multipart content type in a build without libxml2,
  when a rule chose XML,** is measured whole against the no-files limit
  (`transaction/body.rs:19-34`): decide from `request_body_processor()`.

### R2. Decisions for the owner

- **`SecRuleEngine Off` and the rules of the connection phase.** Five
  `process_*` functions return early when the engine is off;
  `process_connection` does not (`transaction/request.rs:21-40`), so a
  rule of phase 0 still runs its `setvar`, `ctl` and logging.
- **The global `modsec` of a Lua script** (`lua/engine.rs:79-83,
  155-157`): the registry table `luaL_msc` published as a global. No
  upstream test reads it; only `lua/tests.rs` does. Looks like a C++
  accident.
- **OpenAPI:** what is its supported API. `validate_request`,
  `ValidationResult`, the three `http_status`, `CompiledSpec::operation`
  and `undeclared_query_parameters` are used by its own tests only (the
  status policy is `rules/openapi.conf` here). A document of version 3.2
  loads (`spec.rs:371`), where the docs say 3.0 and 3.1. A form field
  `a[5]=1` is reported as `percent_encoding` (`form.rs:119`); several
  types as `expected:(integer, null)` (`error.rs:90`): both are values a
  rule matches.
- **The `sanity-checks` and `ddebug` features of the connector**: two
  compile-time switches of the C module. Neither is built or run by a
  test.
- **`removeWhitespace` deletes every 0xC2 byte** "as C++ does"
  (`remove_whitespace.rs:12-15`): it damages the other two-byte UTF-8
  characters. A transformation is detection: not touched.
- **C++ accidents in debug log text that no test reads:** the load
  errors written over the start of "XML: Failed to create validation
  context." (`validate_schema.rs:146-157`), a literal `%s`
  (`rbl.rs:158-160`).

### R3. Design, by what it would simplify most

Engine, request path:

- **`ActionContext` has ten `ctl` setters that mirror `ctl::Change`**
  (`actions/ctl.rs:156-195`, `actions/context.rs:154-208`): one
  `CtlOverrides::apply(&Change)`. `parse_xml_into_args` is the one field
  seeded from the rule set (the reason `CtlOverrides` needs `rules`), and
  its enum exists twice (`ParseXmlIntoArgs`, body's `IntoArgs`).
- **Whether a response body is kept or inspected: three predicates with
  near names** (`transaction/response.rs:78-141`): one `enum
  ResponseBodyUse { Ignored, CountedOnly, KeptForAudit, Inspected }`.
- **"Rule engine off" written five times** (see R2): one `rules_run()`.
- **`process_uri` and `add_request_header` are long** and mix offset
  bases (`request.rs:44-213`): `off +` on a request line that is at 0.
- **`phase::run` flattens a step into `(rule, chain, removed)` with an
  empty chain as a dummy** that an `expect` of `RuleRun::new` would
  panic on (`eval/phase.rs:31-46`). The evaluation-only types
  (`TransformationResult`, `LogPoint`) live in `rule`.
- **`LogProperties`**: three bits for a choice of two
  (`instance.rs:21-34`); `enum ServerLogFormat`. A Rust API change.
- **The two renderers of a rule message** (`rule/message/text.rs`,
  `json.rs`): bare `200`s beside `REFERENCE_SHOWN`, `masks(t)` four
  times a line, twelve temporary strings in `details`.
- **`capture` and `multiMatch` are `RuleAction`s whose `evaluate` cannot
  run**; `Sanitize::name()` has an `unreachable!` for a state its type
  allows (`actions/sanitize.rs:78`).
- **`SetVar::evaluate`** matches its operation twice
  (`actions/set_var.rs:115-164`).
- Names: `set_var::Collection` beside the storage trait; `Chain {
  continued, is_continuation }`; `VariableSelector::{DictElement,
  Regexp}` beside `Selector::{Key, Regex}`; the one-letter parameters of
  `variables/` (`l`, `a`, `ke`).

Engine, configuration:

- **`find_resource` returns the name unexpanded**, and each caller pays
  for it in its own words (`utils/system.rs:10-37`): return what was
  found (a file, or the files of an expansion). The operators crate has
  the same `ResourceLookup` struct a second time, and five operators
  load a named resource in five ways with four wordings.
- **Optional features are gated five ways** (lua: a disabled twin
  module; maxmind: `cfg!`; openapi: paired functions; https-client: per
  method; audit-log-encryption: 14 sites in 4 files, one a `#[cfg]` on
  an `if let` in the middle of a function). The lua way for all.
- **`AuditLog`**: `""` for "not set" in four strings and `Option` for
  the rest; four `pub` fields and 14 one-line setters; `path1`/`path2`.
- **Parser errors pass through four representations**
  (`parser/build.rs`, `driver.rs`, `rules_set/mod.rs`): one `ParseError
  { at, message }`; the joined text is pinned by upstream tests.
- **`Link` is built in two passes with placeholder values**
  (`rules_set/plan.rs:344-413`); its `Default` is unused.
- **An operator is resolved by name twice** (`parser/build.rs:307-353`),
  the second lookup with a failure that cannot happen.
- **The analysis**: "pure" operators are a list of display names
  (`analysis.rs:815-826`; a method of the trait); the skip a rule leaves
  has four pairs of names (`skips_to`/`marker`/`skip_after`); `Removal`
  takes a `bool` named `certainly`; `Walk::step` and `lint_rules` are
  long, with tuples read as `.0`/`.2`.
- **Three loaders of a file, two of a remote rule set**
  (`rules_set/mod.rs:113-163`, `driver.rs:176`). The `Driver` builds
  into a whole `RulesSet` of which it uses two fields.
- **`DebugLog: Any`** only so that tests can downcast
  (`debug_log.rs:16`); `test_support::Captured` shows the other way.
- **Lua**: `&**t.borrow()` twelve times to log; `run_in` is 107 lines.
- An `io::Error` is reported four ways, and not at all in
  `utils/shared_files.rs:55, 92` ("Failed to open file: X", no reason).

OpenAPI crate:

- **`(root, schema)` through about 30 signatures, in two orders**:
  a `SchemaRef { root, schema }` with `is_array()`, `items()`,
  `property()`, `coerce()`. `coerce.rs` is two modules in one.
- **A schema and its validator are two `Option`s that are both set or
  both not**; the `encoding` object of a form is read as raw JSON for
  every field of every request (`form.rs:96-135`), its styles compared
  as strings where `ParamStyle` exists.
- **`explode: Option<bool>` is read as three states at seven places**;
  location and style are not checked together at load.
- **The values of `OPENAPI_VIOLATIONS` are literals in six files**
  (`"invalid_json"`, `"nesting"`, ...): one enum in `error.rs`.
- **Everything in `spec.rs` is `pub`** in a private module, which puts
  `jsonschema::Validator` and `mime::Mime` in the public surface.
- **The engine matches the operation twice and splits the URI three
  times a request** (`openapi/mod.rs:56-139`), with its own rule for an
  absolute URI; it re-parses `Cookie` where the engine has
  `REQUEST_COOKIES`.
- Long functions: `compile_document` (133 lines), `decode_query`,
  `decode_field`, `convert_object`; the four `validate_*_params` are one
  loop four times. JSON-pointer tokens are escaped at two of seven
  places.

Other crates:

- **The upload temp file is an `Arc` with a `Mutex` and two atomics for
  no remaining reason** (`multipart/tmp_file.rs`): the parser can own
  plain values and return them.
- **"The parse failed" is a flag and a message, set as a pair at eight
  places** (`multipart/mod.rs`); `fail` is also used for a notice that
  is no error.
- **Multipart offsets**: one value through two channels (`parse(..,
  offset)` and `Context::offset()`), two bases in `value_offset`.
  `Flag` (which variable) beside `Flags` (the parser's anomalies).
- **The libxml2 wrapper is a two-step push API over input that is
  always whole** (`libxml2.rs:431-559`): two `unsafe impl Send` go with
  one-call functions. The external-entity policy is thread-local state
  that two operators read back.
- **`VariableValue::byte_summary`**: a cache slot whose meaning is a
  convention of its one caller.
- compat `json.rs`: a 125-line `parse` with one block six times.
- Names from the C++ source in the body crate and the operators (`mpp`,
  `nfiles`, `op_parm`, `cpfnumber`, ...). Test support of the body crate
  is generic over a module for a comparison that is over.

## Review by crate, 2026-12-14

How it was made: one reader per crate (the engine in five parts), each
reading every line of its part at `179714a`..`62144fb` and running
nothing; the test tools (`src/bin/`), the fuzz targets and the challenge
(`challenge.rs`, new that day) read here. What is marked **reproduced**
was run before it was written down; the rest is from reading, and is to
be reproduced by a test before it is changed. "As C++" means the C++
library does the same; it is not a reason to keep it. A finding marked
**(fixed)** was reproduced, by a test that failed or by a measurement,
and is fixed on the branch of the review (NAT-2 is a guard: it was not
reproduced).

State on 2026-12-14, 17 findings fixed. Reproduced and fixed: the
challenge key (K1), OP-2, VAR-3 with TX-10, TX-2, TX-4, TX-5, TX-7,
TX-8, RS-1, PAR-1, BODY-3, OAS-15, INJ-2, INJ-3, NAT-1; NAT-2 guarded.
One claim did not hold as written: the first half of BODY-3 (a boundary
cannot be 1,000 hyphens times the body: the header is refused above
1,024 bytes; the worst case measured was 7 times a plain body).

Not started, no decision needed: TX-6, TX-11, OAS-1 to OAS-5, OAS-7,
OAS-8, OAS-11, COL-1, PAR-2, PAR-5, RS-2, RS-4, RS-5, RS-6, and the
design items of every part. (INJ-1, INJ-4 and INJ-5 were fixed on
2026-12-15, with INJ-6, found then.)

For the owner to decide (they change what is refused, what a rule
sees, a load error or the C API): BODY-1 (limits during the parse),
VAR-1, TFN-1 to TFN-4, OAS-6, ACT-6, COL-4, TX-1 with
RS-3 (which configuration wins in a merge; E2), TX-9 (the mode of the
serial log), CAPI-1, PAR-3, RS-7 and RS-8 (how a chain and a tag are
named by exclusions), INJ-7 (the detections libinjection has and this
detector narrowed) and INJ-8 (the license of the crate). OP-1, OP-3 and
OP-5 were decided on 2026-12-16 (K8).

### K1. The challenge (`crates/modsecurity/src/challenge.rs`)

- **Done, reproduced: without `SecChallengeKey` each nginx worker had its
  own key.** The key of the process was made at its first use, which is
  a request, in a worker: a token solved for one worker did not verify in
  another (141 of 200 requests with a solved cookie were challenged again
  with four workers), nor after a reload. It is made with the first rule
  set now, which nginx loads before it forks. `test/nginx/challenge.sh`
  is new: the challenge had no test through nginx.
- Found fine: the mac covers every field with its length, the numbers
  are refused unless canonical, the comparison is constant-time, the
  work is checked after the mac (a forged value costs one HMAC per key).

### K2. `modsecurity-body`

No out-of-bounds, overflow or reachable panic was found, and no upload
file is left on an error path.

- **BODY-1. Multipart fields skip `SecArgumentsLimit` and are not in
  `ARGS_COMBINED_SIZE`** (`multipart/mod.rs:692-694`,
  `transaction/body.rs:233-235`): the parser writes `ARGS` and
  `ARGS_POST` straight into the variables; the limit and the size are in
  `ArgumentWriter::add`, which the other three processors use. CRS
  920390 cannot fire on multipart. As C++. One
  `Context::add_argument(name, value, offset)` as `xml::Context` has.
  Counting shows rules more; enforcing the limit hides arguments past
  it: the owner's.
- **BODY-2. A multipart body without a `Content-Type` is not parsed and
  reports no error** (`transaction/body.rs:142`), reachable with
  `ctl:requestBodyProcessor=MULTIPART`: the parser's own "Content-Type
  header not available" cannot be reached.
- **BODY-3 (fixed). Two places do work far larger than the body.**
  `multipart/mod.rs:408-411`: every line that is not a boundary is
  searched for `--boundary` position by position (a boundary of 1,000
  hyphens: 4 MB of comparisons per 4 KB): `chars::find`.
  `multipart/part.rs:285`: every folded line rebuilds the whole header
  (4,096 folds of 3 bytes: 8 MB of copying for 12 KB of body).
- **BODY-4. Nothing bounds the parts or the headers of a part during
  the parse**: `SecRequestBodyNoFilesLimit` is compared after it
  (`transaction/body.rs:153-156`); a header line of 5 bytes costs a map
  entry and three allocations.
- **BODY-5 (fixed 2026-12-15: every origin is a range of the body;
  MIGRATION.md). Three origin offsets are wrong, and the recorded trace
  has them as expected** (`tests/data/multipart.trace`): a file's start
  (`part.rs:124-129`, two too far), the values after a line longer than
  a piece (`part.rs:399-403`, short by the line ends), the part headers
  (`part.rs:108-112`) and quoted names (`content_disposition.rs:214`, one
  too far). Log references only: the audit log sanitizer compares the
  bytes and searches. `offset-variable.json` may pin the first.
- **BODY-6. XML into `ARGS`: the text of an element that also has a
  child is dropped** (`xml.rs:99-131`): `<user>PAYLOAD<x/></user>` gives
  `xml.user.x` and nothing for `PAYLOAD`; with `SecParseXmlIntoArgs
  OnlyArgs` no variable has it. Attributes never become arguments.
- **BODY-7. Without `SecUploadDir`, upload files are made in `/`**
  (`multipart/tmp_file.rs:47-53`, `transaction/body.rs:251-255`): the
  engine gives one string and the crate splits it at the last `/`.
- **BODY-8 (fixed 2026-12-15; MIGRATION.md). A second
  `name`/`filename` is found by "the first is not empty"** (`content_disposition.rs:404, 421, 438`): `filename="";
  filename="x.php"` passes without `MULTIPART_DUPLICATE_PART_HEADER`.
  `Option<Located>`.
- **BODY-9. A line that failed is tried again as the final boundary**
  (`multipart/mod.rs:334-336, 575-577`).
- (done 2026-12-15) Dead code: "Invalid boundary (final duplicate)",
  the `bool` of `complete`, an implied length check. (The "part name
  missing" branch is not dead: a final boundary without a line end
  reaches it while the headers of a part are not finished.) The unused
  match arms of `transaction/body.rs` went with the trait methods.
- (done 2026-12-15) Design: the flags are reported once; the upload
  settings are an argument of `parse`; `add_with_len` and
  `set_with_len` are gone; a temp file that could not be made is an
  `Err`; `unmatched_boundary` is an enum; `modsecurity-native` is an
  optional dependency. Still open: `Parsed` could return the parts and
  the anomalies as data, which removes `Flag`, `Entries` and BODY-1
  with them.
- **BODY-10. `chomp` keeps a C++ accident** (`multipart/part.rs`): a
  header value, or a folded line, that is only a line break keeps the
  line break (`X:\r\n` has the value `"\r\n"`, and a blank folded line
  puts a CR LF in the middle of `MULTIPART_PART_HEADERS`). Removing it
  takes two bytes away from what a rule on that variable sees: the
  owner's.

#### The outside review of 2026-12-15

A review of the crate from outside the project (by reading, at
`1956af4`). What became of each of its points:

- **1.1 Origins use different bases:** not as described (the bases were
  one; the pinned cases of `offset-variable.json` agree), but BODY-5
  was real. Fixed: the parser reports ranges of the body and the
  transaction adds where the body is. The audit log sanitizer never
  depended on them.
- **1.2 `MULTIPART_FILE_LIMIT_EXCEEDED` never set:** fixed (1 over the
  limit; not set otherwise, because ten upstream cases read it as
  nothing).
- **1.3 A broken body gives no parts:** documented on the module.
  Reporting the parts read so far changes what rules see: the owner's.
- **1.4 `form-data` and parameter names are case-sensitive:** kept (the
  body is refused, not misread), with a comment and a test.
- **1.5 The libxml2 entity loader is set for every parse:** it is
  thread-local in a libxml2 built with threads (every distribution's);
  `xmlCtxtSetResourceLoader` needs libxml2 2.14. Open, low.
- **1.6 Unix only:** so is `modsecurity-native`; said in the crate
  documentation.
- **2.1 One write for each line of an upload:** fixed, one write for a
  file (511,505 -> 1 for 10 MB of text).
- **2.2 The content of a file is copied:** the parser keeps no copy
  now. `FILES_TMP_CONTENT` with `SecUploadKeepFiles On` alone stays as
  it is: the reference manual says the variable needs one of the two.
- **2.3 Work for every line:** the settings are read once; the search
  for the delimiter in a data line was bounded earlier (BODY-3).
- **2.4 XML is parsed twice with `SecParseXmlIntoArgs On`:** true (13.2
  ms against 5.7 ms for 10,000 elements in the benchmark). One parse
  needs a walk of the libxml2 tree in `modsecurity-native` that gives
  what SAX gives, text between child elements included (BODY-6). Open,
  size M.
- **2.5 JSON is parsed again for sanitizing:** kept. Recording spans in
  the first parse costs every JSON request for the few with a
  `sanitise*` action.
- **3.1 A streaming parser:** not done. The engine keeps the whole body
  for `REQUEST_BODY` and the audit log, phase 2 runs after it, and
  refusing a body during the parse is BODY-1 and BODY-4, the owner's.
- **3.2 Shared temp files:** fixed, `TmpFile` has one owner.
- **3.3 The `Context` trait:** fixed (four methods; no `offset`, no
  `_with_len` pairs, no `uploads`).
- **3.4 Errors are strings:** kept. The texts are what the regression
  suite and `REQBODY_ERROR_MSG` rules read, and nothing matches on a
  kind.
- **3.5:** the Content-Disposition value is taken, not cloned.
- **4 Tests:** origins, the file limit, the case variants and a
  benchmark (`benches/request_body.rs`) are there. The chunking
  property belongs to a streaming parser.

### K3. `modsecurity-openapi` (second pass)

The pattern of every bypass below: the validator takes one reading of
the request where a backend may take another, and resolves it quietly.

- **OAS-1. A `#` in the request target hides the rest of the query**
  (`openapi/mod.rs:58`): `GET /pets?x=1#&limit=999999` validates `x=1`;
  nginx forwards the target as sent, and a backend that gives `#` no
  meaning reads `limit`. The engine cuts `QUERY_STRING` the same way
  (`transaction/request.rs:50-54`).
- **OAS-2. A repeated key is validated once, in four places**: an
  exploded form object (`params.rs:211-216`, the last wins), a
  non-exploded one (`:221-224`, the first), a form field with a
  `contentType` (`form.rs:105`, the last), `insert_path` of form bodies
  and `deepObject` (`form.rs:229-262`, overwrites).
- **OAS-3. Duplicate JSON keys: the last wins** (`body.rs:57`).
- **OAS-4. Dot segments are path parameter values** (`lib.rs:50-64`):
  `/files/../admin` is the operation `/files/{a}/{b}`.
- **OAS-5. A schema without a top-level `type` (an `allOf` around a
  `$ref`, `oneOf`, none) gets its raw value parsed as JSON**
  (`coerce.rs:67-71`): `"abc"` with its quotes passes `pattern:
  ^[a-z]+$`, and `?name=123` is refused as not a string.
- **OAS-6. An operation without `requestBody` accepts any body**
  (`lib.rs:75-77`). The owner's: it blocks more.
- **OAS-7. A header parameter on several lines is validated line by
  line** (`params.rs:76-81`): `maxItems` and `uniqueItems` are evaded;
  `X-Ids: 1, 2` is refused for its space.
- **OAS-8. XML: child elements and attributes under a scalar property
  are dropped** (`xml.rs:86-94`).
- **OAS-9. `explode` omitted: a comma splits an array item**
  (`params.rs:231-246`), where the default of `form` is one item per
  key. Pinned by the crate's own tests.
- **OAS-10. The text `null` is the JSON null** (`coerce.rs:93`), and
  `nullable` adds `null` to an `enum` that does not list it
  (`dialect.rs:75-79`).
- **OAS-11. `format` is never checked** (`spec.rs:352-355`): draft
  2020-12 takes formats as annotations unless asked. `uuid`,
  `date-time`, `email`, `ipv4` pass anything; `int32` has no range. The
  docs and `error.rs` say otherwise.
- **OAS-12. YAML merge keys (`<<: *base`) are not applied**
  (`spec.rs:206-209`): the schema loads with no constraints.
- **OAS-13. A parameter with `content` instead of `schema` is checked
  for presence only** (`spec.rs:542-545`).
- **OAS-14. `servers`**: a server without a path is dropped when another
  has one (`spec.rs:279-282`); only the `default` of a variable; those
  of a path or an operation are ignored.
- **OAS-15 (fixed). Quadratic work on a form body** (`form.rs:47`): a
  linear search of the fields per pair; reproduced: 1.2 MB of 150,000
  names took 17 s. Left: the body is decoded even after its content
  type was refused.
- **OAS-16. `split_bracket_path` drops what follows a `]`**
  (`form.rs:201-221`).
- **OAS-17. Reproduced: a path template with two parameters in a segment
  (`/files/{name}.{ext}`) does not load** ("Only one parameter is
  allowed per path segment", of the router): a valid document, a clear
  error, not in the docs.
- Docs: nothing says what is not validated (multipart and other bodies,
  undeclared parameters, `discriminator`, `security`, the XML root's
  name); "the path is taken as sent" where each segment is decoded;
  trailing slashes, `HEAD` as `GET`, the ignored `Accept`,
  `Content-Type` and `Authorization` header parameters are not said.
- To check: which regex engine `pattern` runs on, and what a hit
  backtrack limit answers.
- Dead: `#[derive(Serialize)]` on four types (`serde` is then a
  dev-dependency), `impl Default for CompiledSpec`. Comments of the
  project the crate came from (`lib.rs:208`, `params.rs:113, 233`,
  `spec.rs:115`).
- New: the fuzz target `openapi` (`fuzz/src/openapi.rs`, two documents
  in `fuzz/openapi/`).

### K4. The engine: `transaction/`, `audit_log/`

- **TX-1. The audit log merges the other way from everything else**
  (`audit_log/mod.rs:381-412`): the parent wins, so an nginx `location`
  cannot change `SecAuditEngine`, `SecAuditLog`, the parts or the format
  of its `http` block. As C++. This is E2 of the first review, with its
  cause.
- **TX-2 (fixed). A request body is logged unsanitized, or with
  `SecRequestBodyAccess Off`, when phase 2 never ran**
  (`transaction/sanitize.rs:329-337`): the connector appends buffers and
  stops on an intervention; `logged_request_body` returns the raw body
  when nothing was parsed.
- **TX-3.** BODY-1, seen from the engine.
- **TX-4 (fixed). The query string is written in clear when part B is encrypted
  and not logged** (`audit_log/format.rs:245-247, 311-315`):
  `SecAuditLogEncryptedParts B` with `SecAuditLogParts AFHZ` has
  `"uri":"/login?token=..."`.
- **TX-5 (fixed). The transaction id is used raw in file names**
  (`audit_log/writer/parallel.rs:77`, `transaction/body.rs:251-255`):
  with `modsecurity_transaction_id "$http_x_request_id"` a request with
  a `/`, a NUL or 240 bytes there has no audit log entry; an empty id
  puts every transaction of a second in one file.
- **TX-6. A body limit without a limit action leaves a hole in the
  body** (`transaction.rs:380-401`): the piece that crosses the limit is
  dropped and a later smaller one is appended. As C++.
- **TX-7 (fixed). The response media type is not trimmed**
  (`transaction/response.rs:45-49`): `text/html ; charset=utf-8` is not
  a listed type, and its body is not inspected.
- **TX-8 (fixed). The JSON audit log entry can be invalid UTF-8**
  (`audit_log/format.rs:312-346`): the URI, the response body and the
  response headers are written raw, the request's through
  `to_hex_if_needed`. A client can make its own entry unreadable to a
  strict parser.
- **TX-9. The serial audit log and the index are created with the
  umask's mode**, not `SecAuditLogFileMode` (`writer/mod.rs:36`).
- **TX-10 (fixed). The HTTPS audit writer posts without a timeout** in the
  logging phase (`writer/https.rs:19`); to check against the client's
  defaults.
- **TX-11. A step called twice adds its data twice** (a second
  `process_uri`, `process_request_body`, `process_logging`); no panic
  for any order.
- Quadratic at log time: a hidden argument scans the body once per
  occurrence (`sanitize.rs:192-198, 350, 376-380`); `json_headers` and
  `Sanitize::hide` search linearly per item.
- Design: `Writer::Parallel { log, log2 }` opens two files and writes
  one; `ArgumentWriter` is built field by field in three places;
  `debug_log.rs:61-69` records the file name before the open succeeds;
  part I is documented as not implemented (`audit_log/mod.rs:128`).

### K5. `modsecurity-capi`

Every `msc_*` body runs under `catch_panic`, every pointer is checked,
every `unsafe` block has a `SAFETY` comment that holds; the 37 symbols
are the 35 of v3.0.17 and two additions.

- **CAPI-1. `msc_intervention` differs from v3.0.17**
  (`src/transaction.rs:333-349`, `src/intervention.rs:37-44`): it
  returns the caller's `disruptive` field (C++: the transaction's), and
  keeps the caller's `url` when the intervention has none (C++: NULL),
  so a struct that is reused carries a redirect into a later deny; `log`
  is `""` where the C connector tests for NULL.
- **CAPI-2. `msc_new_transaction_with_id` with a NULL or empty id** makes
  a transaction with the id `""` (see TX-5).
- **CAPI-3. `msc_request_body_from_file` takes the path as lossy text**
  (`src/transaction.rs:193-201`), where `msc_rules_add_file` keeps the
  bytes.
- **CAPI-4. The ABI test checks names and the SONAME**, not signatures
  or the layout of `ModSecurityIntervention`; the repository ships no
  header.
- After a panic, `msc_process_logging` is a no-op: the request has no
  audit log entry.

### K6. `modsecurity-native`

Every `unsafe` block has a `SAFETY` comment, ownership is RAII
throughout, and the lifetimes of the LMDB wrapper make misuse a compile
error. Nothing found in `lua.rs`, `posix.rs` or the rest of `lmdb.rs`.

- **NAT-1 (fixed). `@rxGlobal`: an empty match ahead of the search start is
  found again from every offset before it** (`regex.rs:411-464`):
  `(?=b)` on `aab` gives the match at 2 three times; a pattern that can
  match empty only at the end (`$`, `\b`, `\s*$`) on n bytes does n
  searches of n bytes and n captures, and the match limit is per search.
  As `pcre2demo`: after an empty match, continue from its end.
- **NAT-2 (fixed). `Regex::find_at` is a safe function that can give the JIT an
  offset past the subject** (`regex.rs:470-483`), for a pattern that can
  match empty. Its one caller keeps the offset inside. A check at the
  top.
- **NAT-3. LMDB's reader table has its default of 126 slots**
  (`lmdb.rs:99-125`), one per reading thread of every process, kept
  until the thread ends: `MDB_READERS_FULL` is handled nowhere.
- **NAT-4. A failed first open of the store is kept for the life of the
  process** (`lmdb.rs:73-86`, and `collections/backend/redb.rs:31-42`):
  one `EMFILE` at a worker's first use ends its collections.
- **NAT-5. `CompileError` drops PCRE2's reason and offset**
  (`regex.rs:26-30, 245-262`). The parser's text is pinned by upstream:
  the reason can go to the end of it or to the debug log.
- Allocation failures of PCRE2 objects are not checked on the fallback
  path (`regex.rs:315-359`); a null context runs a search that asked for
  a limit without one.
- `SaxParser` keeps the handler table alive for a requirement libxml2
  may not have (it copies the table); the `SAFETY` comment of `Send for
  Document` says "only read", where validation writes to it (sound: not
  `Sync`); `SchemaError::Load` is documented as "the file cannot be
  read", which comes out as `Parse`.
- libxml2 is linked twice (`build.rs:13`, `libxml2.rs:175`); `libc` is
  needed by `testing` only; `MDB_MAP_RESIZED`, `MDB_PANIC`,
  `MDB_READERS_FULL`, `crlf_is_newline` and `Capture::new` are public
  and unused outside.
- `libxml2.rs` (786 lines, most of the crate's `unsafe`) has no test of
  its own: it is tested through the body and the operators.

### K7. `modsecurity-collections`

- **COL-1. A plain write to an expired record that nobody read keeps
  the stale state** (`backend/stored.rs:129-141`,
  `in_memory_per_process.rs:47-54`): only `update` (`+N`) takes an
  expired record as absent. `setvar:ip.x=5` after the expiry stores a 5
  that is already expired; a lone `expirevar` brings the old value back.
  The crate's contract test asserts the second (`backend/mod.rs:115`).
- **COL-2. A read error in a walk is the end of the data**
  (`backend/lmdb.rs:141-153, 243`, `redb.rs:148, 175`): a damaged file
  gives part of the values and no error.
- **COL-3. `resolve_key` is a prefix walk that keeps the exact key**
  (`stored.rs:262-266`), where `get` is that key.
- **COL-4. The owner's: `MDB_DUPSORT`**, kept so that the file could be
  shared with the C++ library. It costs a 511-byte limit on a record and
  a read-delete-put for every write, and the file is deleted at every
  boot now.
- **COL-5. Without `initcol`, `setvar:ip.x=1` is stored under the key
  `""`**, one record for every client (`collections.rs:17-30`): an
  `Option` would show it to the callers.
- `Collections` has five `pub` fields and a `match` to the same five;
  four `cfg_attr(allow(dead_code))` on the record codec; a failure of
  the boot marker is reported with the path of the data file.

### K8. `modsecurity-operators`

No panic reachable from request bytes was found. The weak side is the
parameter: what a rules file gives an operator becomes "never matches"
or "always matches" where a load error belongs.

- **OP-1. An operator that does not expand its parameter accepts a
  macro and uses the text without it** (`operators/operator.rs:187`;
  only `@rx`, the comparisons and the string operators expand):
  `@ipMatch %{tx.allow}` is an empty set, so `!@ipMatch %{tx.allow}`
  matches every client; `@pm %{tx.words}` has no phrases; `@verifyCC
  %{tx.re}` has the expression `.*`. A load error, from a field of the
  operator table.
- **OP-2 (fixed). `never_matches_plain` is wrong for `(?x)`** (`rx/plain.rs:
  39-68`): `regex-syntax` skips spaces inside a class in verbose mode,
  PCRE2 does not; `(?x)^[ -~]+$` is taken as never matching a plain
  value, and the rule skips `abc`.
- **OP-3. `@pmFromFile` takes lines as they are**
  (`pm_from_file.rs:32, 51-53`): a file with CRLF line ends has phrases
  that end in `\r` and never match; a line of spaces is a phrase.
- **OP-4. Three operators record an offset that is not a range of the
  value**: `@within` (a position in the parameter, `within.rs:35`),
  `@validateUrlEncoding` and `@validateUtf8Encoding` (past the end).
  `sanitizeMatchedBytes` then keeps nothing.
- **OP-5. `@pm` content never fails** (`pm.rs:10-62`): an invalid hex
  digit gives the whole parameter as a literal, an odd digit is dropped,
  an open block is accepted, and `|20|` cannot put a space in a phrase
  (decoded before the split).
- **OP-6. A schema or DTD is not parsed when the rules load**: a file
  that is no schema makes the rule match every XML body. (The test "XXE
  2" needs the load at evaluation to stay.)
- **OP-7. `@fuzzyHash`**: a threshold of 0 matches every value and one
  over 100 none; the file's hashes are parsed again at every evaluation.
- **OP-8. `@rxGlobal` with `capture` makes one `TX` entry per match**,
  a count the client chooses, where the doc says `TX:0`..`TX:9`.
- **OP-9. `@verifySSN \d+` on n digits is n searches of the rest**
  (`candidates.rs:22-39`): the limit is per search.
- **OP-10. `@rbl` takes the first `getaddrinfo` entry**: an AAAA first
  is "Unsupported address family", no match.
- The same logic more than once: `VerifyCC` and `VerifyNumber` (with an
  empty-literal guard in one only, and `regex-dollar-endonly` ignored by
  the four); "bytes to an IP address" three times with two policies for
  `::ffff:1.2.3.4` (`@rbl` unmaps, `@ipMatch 10.0.0.0/8` does not match
  it); the kept-or-fresh loading of a DTD and of a schema.
- Design: the UTF-8 check is hand-written and its own test proves it is
  `std::str::from_utf8`; `Operator` has a state it calls `unreachable!`
  (`Engine(EngineOperator)`); `expanded_in_message` is a C++ accident
  kept as a flag; the number checks are C-shaped and disagree on extra
  digits; `GeoDb::open` replaces the error of the system by a sentence,
  and with two databases the address is parsed and refused twice;
  `Matcher::find` returns the end and its caller computes the start;
  `@validateByteRange` records one offset per bad byte (a megabyte of
  binary: a million entries in the message).
- Names: the rule's file is `file`, `config` and `config_file`; `tree`,
  `resf`, `ip_str`, `sequencial`; "Added RXL match".
- Tests: `every_operator_is_built` takes an `Err` as built.

A second review of the crate (2026-12-16, at `370a141`) confirmed the
above (OP-2 stays fixed) and found more:

- **OP-11 (fixed). `never_matches_plain` took PCRE2's `[[:<:]]` and
  `[[:>:]]` (word boundaries) for classes of characters**: `@rx
  [[:<:]]admin[[:>:]]` skipped the plain value `admin`. Only the POSIX
  names both libraries have are read through now.
- **OP-12. Client-sized side effects**: `@validateByteRange` records one
  offset per bad byte (with OP-8).
- **OP-13. `@validateDTD` and `@validateSchema` hold a lock for the whole
  validation**: every transaction that evaluates the rule waits on it.
- **OP-14. `@rbl` finds its provider by a substring of the zone**
  (`nothttpbl.org.example` is httpbl), and resolves on the request path
  with no timeout.
- **OP-15. `@ipMatch` and `@geoLookup` do not unmap `::ffff:a.b.c.d`**,
  `@rbl` does: `!@ipMatch 10.0.0.0/8` matches `::ffff:10.0.0.1`.
- **OP-16. Without libxml2, `@validateDTD` and `@validateSchema` load and
  match every value.**
- Design: `Context` mixes read-only settings with what a match records
  (and has an item that exists only with the `libxml2` feature);
  `evaluate_negatable` stands for a third result; the operator table does
  not enforce what it knows (parameter, availability) and four tables
  name the operators; the match message shows the literal of some
  operators, which is the parameter with its macros removed.

Decided by the owner on 2026-12-16, each to be its own commit with an
entry in `MIGRATION.md`:

- OP-1: a macro in the parameter of an operator that does not expand it
  is a load error.
- OP-3: `@pmFromFile` drops a trailing `\r` and skips blank lines; other
  spaces stay part of the phrase.
- OP-5: invalid `@pm` content is a load error, and the phrases are split
  before the hexadecimal is decoded.
- OP-7: the threshold of `@fuzzyHash` is 1 to 100, and a line of its file
  that is not a hash is a load error.
- OP-8: `@rxGlobal` captures `TX:0` to `TX:9`. The offsets an operator
  records are ranges inside the value, merged and bounded in number; past
  the bound one range covers the first to the last, so that
  `sanitizeMatchedBytes` hides no less than before.
- OP-15: `@ipMatch` and `@geoLookup` unmap `::ffff:a.b.c.d`, after it is
  checked what address nginx gives when it listens on both families.
- OP-16: without libxml2, `@validateDTD` and `@validateSchema` are a load
  error.

### K9. The engine: `variables/`, the embedding API, `utils/`; `modsecurity-types`, `modsecurity-compat`

The table that declares each variable once, the lazy values and
`Source` as one enum make the data side short. `inspection` is a clean
typestate API, used by the middleware and the examples (not by the
connector or the C API, which drive `Transaction`). Nothing found in
`run_time_string.rs`, `phases.rs`, `cnum.rs`, `errno.rs`.

- **VAR-1. A rule's own exclusion (`!ARGS:x`) is honoured by some
  sources and ignored by others** (`variables/variable.rs:149-186`,
  `multi.rs:164-168`, `rule.rs:112`, `xml.rs:58`): honoured for `ARGS`,
  `ARGS:/re/`, the `*_NAMES`, `TX` and the persistent collections;
  ignored for `ARGS:key` (`ARGS:a|!ARGS:A` and `ARGS:a|!ARGS:/^a$/`
  inspect `a`), `RULE`, `XML:/xpath` (it compares the key with the full
  name) and `&VAR`. Honouring it stops inspecting a value: the owner's.
- **VAR-2. Three exclusion mechanisms**: a rule's own `!X` is pushed
  into every resolver of three crates (the cause of VAR-1);
  `SecRuleUpdateTarget*` and `ctl:ruleRemoveTarget*` are each one filter
  over resolved values. Compiling the first into the filter of the
  second removes `key_exclusion`, `adds_key_exclusion`,
  `belongs_to_collection`, `has_key_exclusions` and a parameter of five
  resolvers. Large; the differential decides.
- **VAR-3 (fixed). The HTTPS client has no timeout**
  (`utils/https_client.rs:44-51`; every timeout of ureq 3.5 defaults to
  none): an audit log server that accepts and never answers holds the
  nginx worker in the logging phase for good; `SecRemoteRules` hangs
  the load the same way. (TX-10, confirmed in the client's source.)
- **VAR-4. The middleware buffers the whole request body when no rule
  will see it** (`middleware.rs:246-288`): with `SecRequestBodyAccess
  Off` every upload is held in memory twice. The response side has
  `is_inspected()`; the request side has not.
- **VAR-5. `!VAR` is a `Source` variant whose `evaluate` cannot run**
  (`variable.rs:72, 179`): `enum Target { Inspect, Exclude }` from the
  parser; `exclusion_base` and half of `has_key_exclusions` go.
- **VAR-6. `ENV:/regex/` loads and looks up a variable named like the
  regex** (`variables/mod.rs:125-128`).
- **VAR-7. `RULE:key` is the one key compared with case**, where
  `RULE:/regex/` ignores it (`rule.rs:119-125`): `%{RULE.ID}` is empty.
- **VAR-8. `inspection`: an intervention with status 200 and no URL
  marks the transaction interrupted and loses its log line**
  (`inspection.rs:63-68`); the middleware writes `Intervention.log`
  nowhere.
- **VAR-9. `JsonValue` is dropped recursively though the parser is
  iterative** (`compat/json.rs:602-612`): reachable from
  `modsec-audit-decrypt` and the test tools only.
- C++ accidents in names that no upstream test reads: a computed value
  is named in four ways (`WEBAPPID` has an empty key, so
  `MATCHED_VAR_NAME` is empty; `REMOTE_USER` is keyed
  `REQUEST_HEADERS:Authorization`; `SecRule time_hour` logs `time_hour`);
  four display names (`UNIQUEID`, `STATUS` for `STATUS_LINE`, ...), with
  which the variable-level `ctl:ruleRemoveTarget*` misses `UNIQUE_ID`;
  three flags of the table for what C++'s Lua lookup did not find;
  `MATCHED_VAR_NAME` has the origin of the value with the length of the
  name.
- The same thing twice: the name of each computed variable
  (`variables/mod.rs:134-149`, `computed.rs:44-82`); an exclusion regex
  compiled a second time, with an error that cannot happen; the "nothing
  to answer" test of an intervention (`inspection.rs:68`,
  `http_support.rs:79`).
- Small: `computed.rs:88-90` says "the first `Authorization` header" and
  takes the last; the tests of `chars` are in the engine
  (`utils/string.rs:32-66`); `flush()` on a `File`; `rustix`, `nix` and
  `mlua` have no reason in the engine's `Cargo.toml`.
- Pinned, though it looks like an accident: a name without a separator
  is its own directory (`operator-ipMatchFromFile.json:87`).

### K10. `modsecurity-transformations`

No reachable panic, out-of-bounds index or superlinear work was found;
every transformation handles a cut escape (`%4`, `%u00`, `&#x`, `\u12`,
`0x4`, `/*`). The four below are C++ accidents that only the crate's own
tests pin; each changes an output, so each is the owner's.

- **TFN-1. A final `9` empties the output of `t:base64DecodeExt`**
  (`base64.rs:111-150`): the value of the digit `9` (61) is compared
  with the code of `=` (61). `Zm9v9` gives `""` where `Zm9vA` gives
  `foo`: a value can be hidden from the rule.
- **TFN-2. `t:utf8toUnicode` drops every NUL byte but a last one**
  (`utf8_to_unicode.rs:43-46`): a later `@rx \x00` in the rule never
  sees it.
- **TFN-3. `t:normalisePath`: `/a/..` gives `""`**, by a branch that is
  always undone (`normalise_path.rs:60-63, 105-108`): remove the branch,
  or make it give `/`.
- **TFN-4. `t:parityEven7bit` and `t:parityOdd7bit` give the opposite
  parity for a byte over 0x7f** (`parity_7bit.rs:6-18`): the parity is
  taken over eight bits.
- Tests: half of `round_trips` of `base64_encode.rs` asserts nothing;
  the comment of `remove_comments_char.rs:42-46` says the opposite of
  what happens; the entity table "to be regenerated" by a tool that is
  not here, with nothing that checks it (44 entries, lower case).
- Design: six modules are one-line wrappers with the tests of `base64.rs`
  again; `remove_comments.rs` and `replace_comments.rs` are one state
  machine twice; the escape table and the octal fold of `jsDecode` and
  `escapeSeqDecode` twice; `low_byte_of_code_point` lives in
  `js_decode.rs` for three users; `compress_whitespace.rs` is a 20-line
  loop for `dedup_by`; `in_place` relies on every escape returning a
  length over 0 and nothing says so.
- Names: the read and write cursors are spelled five ways (`read`/
  `write`, `s`/`d`, `i`/`j`, `src`/`dst`, `data`/`d`); `decode_forgiven`,
  `mbedtls_dec_value`, `incomment`. `pub use chars`, `base64::encode` and
  `decode_forgiven` are public and used inside only.

### K11. The engine: `actions/`, `lua/`

Plain arguments are validated in constructors when the rules load, the
closed `RuleAction` enum with `ActionContext` keeps an action out of the
transaction, and the Lua boundary is careful (borrows never held across
a Lua call, a re-entrancy test). No `unsafe` in either directory.

- **ACT-1. `exec:` and `t:lua:` look for a relative script in the
  working directory, then in `/`** (`actions/exec.rs:16`,
  `actions/transformation.rs:44-45`): `find_resource(payload, "")`, never
  the directory of the rules file. `SecRuleScript` does no lookup at all
  (`parser/build.rs:186`). One `lua::script_file(name, config_file)` for
  the three and `@inspectFile`.
- **ACT-2. `m.setvar` stores a value up to its first NUL**
  (`lua/api.rs:86`, `lua/lauxlib.rs:133-142`), where `m.getvar` gives
  every byte: `m.setvar("tx.a", m.getvar("ARGS.a"))` with
  `?a=ok%00<script>` stores `ok`. The same cut on what `main` returns.
- **ACT-3. A wrong literal `expirevar` is not a load error**
  (`actions/expire_var.rs:18-101`): `expirevar:tx.foo=60`,
  `expirevar:ip.foo=1h` load and do nothing, with a debug line per
  request.
- **ACT-4. `expirevar` and `setenv` take their structure from the
  expanded text** (`expire_var.rs:81`, `set_env.rs:25-26`): a value with
  `=` in `expirevar:ip.block_%{tx.id}=3600` makes it "Non-numeric" and
  sets no expiry. `setvar` is split by the grammar at load.
- **ACT-5. `status` accepts 0..=65535 and `severity` 0..=255**
  (`status.rs:13-16`, `severity.rs:26`): `deny,status:0` reaches the
  connector as `NGX_OK`.
- **ACT-6. A script that fails at request time is "no match", told to
  the debug log only** (`lua/engine.rs:62-72`): a `t:lua` script that
  raises leaves the value as it was, and request data that makes it
  raise skips the transformation. The owner's: whether a failing script
  counts as a match; at least the server log should have it.
- **ACT-7. `m.getvar("ARGS:a.b")` is an unknown variable**
  (`lua/lookup.rs:15-22`): the first `.` anywhere wins over the `:`.
- **ACT-8. `xmlns` removes the last character of an href that starts
  with a quote**, whatever it is (`actions/xmlns.rs:21-25`).
- **ACT-9. The `SAFETY` comment of `lua::new_state` does not hold**
  (`native/src/lua.rs:6-10`): "the engine only loads binary chunks it
  produced itself", and `load_file` loads a file that starts with 0x1b
  as bytecode, which Lua does not verify.
- **ACT-10. `ctl:ruleRemoveTargetById=1;ARGS:a;ARGS:b` drops the
  second target**; `1;;ARGS` has the target `""`; `1;ARGZ:x` loads.
- **ACT-11. The record key goes into the storage key unescaped**
  (`collections/src/lib.rs:55-59`): with `setsid:%{REQUEST_COOKIES.sid}`
  a client whose id is `victim::<app>::x` writes entries that a whole
  read of the record `victim` lists. To check.
- The same thing more than once: ten of the 37 files are one line of
  behavior in three groups (`setrsc`/`setsid`/`setuid`/`initcol`; `log`/
  `nolog`/`auditlog`/`noauditlog`; `deny`/`drop`); `m.setvar` repeats
  `set_var::Collection`; "decimal digits only" three times.
- Small: `block` and `xmlns` have an empty `evaluate` like `capture`;
  five `pub string` fields nothing reads; `initcol` names its key
  `collection_name` and has a context method only to log it; `setvar`
  logs "Saving variable" before it stores; `lua/engine.rs:161` writes
  an empty debug line per script; "Setting SecAuditEngine to 3".

### K12. The engine: `parser/`, `rule/`, `eval/`; `modsecurity-seclang`

The grammar knows shapes, `build.rs` and `settings.rs` give names their
meaning, the plan answers what depends on the rule set once, and `eval`
is small. The weak edge is what the rule set adds to a rule
(`SecDefaultAction`, `SecRuleUpdateActionById`), stitched in at run
time; and the loader forgives too much.

- **PAR-1 (fixed). An `Include` of a file that includes itself overflows the
  stack** (`parser/settings.rs:585-606`): `Include /etc/modsec/*.conf`
  inside `/etc/modsec/main.conf` aborts the process with no error.
- **PAR-2. A failed `SecRemoteRules` download is ignored unless
  `SecRemoteRulesFailAction Abort` was given** (`settings.rs:617-623`):
  the manual's default is Abort; the rule set loads without its rules
  and nothing says so.
- **PAR-3. An action of `SecRuleUpdateActionById` runs before the
  rule's own**, so "the disruptive action runs last" holds for the own
  ones only (`eval/actions.rs:125-135`): `pass` given to a `deny,
  status:400` rule leaves the status 400 pending for a later `deny`;
  `redirect` gives a 400 with a URL; `status:429` does nothing. As C++.
  One ordered list per rule at compile.
- **PAR-4. `capture` and `multiMatch` in `SecRuleUpdateActionById` or
  `SecDefaultAction` are accepted and do nothing** (`rule/mod.rs:
  146-156`).
- **PAR-5. An unfinished chain loads without a word, and is continued
  by the next `SecRule`** (`parser/driver.rs:118-147`), of the next
  included file too, whose `id` is then neither required nor recorded.
  `SecAction "...,chain"` is accepted.
- **PAR-6. Three load errors have no file and line** ("Rule id: N is
  duplicated", "Disruptive actions can only be specified by chain
  starter rules", "Rules must have an ID").
- **PAR-7. Two settings accept a value and drop it**:
  `SecArgumentSeparator a b`, `SecCookieFormat 2`. The seven unsupported
  directives give "Invalid input" in place of "is not supported" when
  they have a value.
- **PAR-8. A commented-out `#SecRule ... \` drops the next non-blank
  line, after blank lines too** (`seclang.pest:44-54`). To check.
- **PAR-9. `SecUnicodeMapFile a.map  20127` (two spaces) looks for
  `a.map `**; a key that is not UTF-8 (`ARGS:caf\xe9`) is changed
  without a word (`parser/build.rs:108-113`).
- Design: which logs a message goes to is computed per chain match by
  running `log`/`nolog`/`auditlog`/`noauditlog`, and depends on the rule
  set only; `run_action(a, default_context: bool)` serves a `block`
  inside `SecDefaultAction`, and "disruptive or block" is written five
  times; `Link::own_actions` and `selections` filter per match; a
  pending `skipAfter` scans the phase for its marker; `RuleRun::
  sec_rule` is 100 lines; `settings::directive()` rebuilds its table
  for every directive; errors after the action list have the column of
  the last action.
- Dead: `Rule::severity()`, `impl Default for Driver`, `pub` on what is
  `pub(crate)`. `tests/values.rs` of the grammar tests a hand copy of
  the engine's table of forms.

### K13. `libinjection`

No panic, out-of-bounds index or loop without progress was found, and
the SQLi tokenizer agrees with libinjection 4.0.3 function by function.
The inputs below were not run on 2026-12-14; they were on 2026-12-15,
with the C library next to this one, and the bugs among them are fixed.

- **INJ-1 (fixed). XSS: four constructs are read as old browsers did,
  and hide what follows from all five contexts:** `<%` (a comment up to
  `%>`), `<![CDATA[` outside SVG, `<!-->` and `<!--->`, and a backtick
  as a quote. Browsers of today run what follows:
  `<%<script>alert(1)</script>`, `"><!--><script>alert(1)</script>`,
  `"><![CDATA[><script>alert(1)</script>` were not detected, as in C.
  A value with one of them is now read both ways (`Reading`); the HTML5
  suite pins the old reading, unchanged.
- **INJ-2 (fixed). SQLi: `NOT.NOT.NOT...` is quadratic** (`sqli/tokenizer.rs:
  339-360`): each word scans the rest and consumes three bytes; about
  2 * 10^9 steps for 128 KB. As C. Look for the split in the first 31
  bytes.
- **INJ-3 (fixed). SQLi: a NUL does not end a variable name, where it does in
  C** (`tokenizer.rs:29`): `@a\0UNION SELECT 1` is not detected.
- **INJ-4 (fixed). XSS: only `//` is scheme-relative:** browsers take
  `\` as `/`, so `action="/\evil.example"` was not a cross-origin form.
- **INJ-5 (fixed). SQLi: the length of the first token is its text cut
  at 31 bytes:** a number of 32 digits and a comment was whitelisted
  where `1 --` is an attack. As C. A token knows its length now.
- **INJ-6 (fixed). SQLi: a NUL ended a hexadecimal, binary or money
  literal, where it is part of one in C** (the digits are a C string,
  and `strchr` finds a NUL in every string): `1 UNION SELECT
  0x31\x0032--` was not detected. Found by the comparison with C.
- **INJ-7. For the owner: the detections that were narrowed when the
  crate was written.** Five for XSS (a `style` attribute, a URL that
  starts like a scheme, an attribute that starts like an event handler,
  a comment that starts like a keyword, an end tag) and two for SQLi (a
  number, `,` or `-`/`/` and a letter, and a comment; `NOT` between two
  strings). `MIGRATION.md` lists each with what it lets through, and
  the counts of the comparison with C. They are reasoned and measured
  on the corpora, but no one approved them. The one with a cost over
  time is the event handler: a name must be in the list, so the list
  must follow the browsers.
- **INJ-8. For the owner: the license of the crate** is written as
  `Apache-2.0 AND BSD-3-Clause` (the code, and what comes from
  libinjection). The manifest had none.
- Tests (done): the keyword, fingerprint and HTML tables are checked
  for order and for a name twice; the fuzz target `libinjection` calls
  the detectors alone; an exception of the corpus that is no sample is
  reported.
- Design (done): `fold` returns its tokens (`Folded`, no allocation)
  and `fetch` is a method of `Rest`; `scan` returns a `Scan`;
  `lookup_phrase` is gone; the punctuation bytes are listed once; an
  HTML name is spelled once (`Name`), without the counter of
  `strip_prefix`. `fold` is still one loop of 180 lines: its rules and
  their order are libinjection's, and the fingerprints were learned
  with them.
- Records (done): `MIGRATION.md` lists every difference from
  libinjection; `testdata/README.md` names the two PortSwigger files;
  the bench measures values shaped like a request's and no longer
  compares with `libinjectionrs`; the operators keep the finding, and
  `@detectXSS` writes it in the debug log.

#### The outside review of 2026-12-15

A review of the crate from outside the project (by reading, at
`85069ff`). What became of each of its points:

- **1.1 XSS: five passes and no early exit:** done. No finding is
  possible without `<` or `=` (proven by reading `scan`, and by a test
  over the corpora with those bytes removed): such a value is answered
  at once. `@detectXSS` and `@detectSQLi` say `never_matches_plain`, so
  the engine does not give them a value of letters and digits.
- **1.2 SQLi: an allocation for every call:** done (`Folded`), 5 to 12%
  less time. The claim to verify, that a value of letters and digits is
  never SQLi, holds: 138 million values tried, and a test that stays.
  The five scans of a value are libinjection's and stay.
- **1.3 Lookups spell the word again for every comparison:** measured,
  and not a cost: a comparison of the search ends at the first byte
  that differs. Spelling the word once and comparing slices made SQLi
  30 to 85% slower (`memcmp`); with a comparison byte by byte it was
  the same as before. Kept for the XSS names only, where it replaces
  four helpers.
- **1.4:** a new line and a `]` are looked for as a byte.
- **1.5 The bench does not measure a request's values:** done; the id
  `openshield` and the comparison with `libinjectionrs` are gone.
- **2.1 The public surface:** done by another way than proposed. The
  suites of libinjection are unit tests, so nothing but the two
  detectors and their findings is public (no hidden module, no
  feature).
- **2.2 Two whitespace predicates:** each says why the other differs.
  One lookup mechanism for all tables: see 1.3.
- **2.3:** `forbid(unsafe_code)`, a license (INJ-8), and why the crate
  has its own version. `Detection::ParserError` stays: the upstream
  unit suite needs an operator whose detector fails.
- **2.4 The adapter copies the fingerprint:** done, and the XSS finding
  is kept too.
- **2.5:** `Fingerprint` says that `t` and `T` are one symbol in the
  database.
- **3.1, 3.2 The narrowed detections are not listed, nor approved:**
  listed in `MIGRATION.md`, with counts from a comparison with the C
  library (INJ-7). The approval is the owner's.
- **3.3 `UPSTREAM.md` should record the libinjection commit:** it did;
  the README points to it.
- **4 Tests:** the two properties, as tests; the fuzz target.

Not in the review, found by comparing with the C library: INJ-6, and
that INJ-1 was real.

### K14. The engine: `rules_set/`

The plan and its analysis are the strongest code of the engine: the
claims are written down, the abstract walk follows `eval::phase` step
by step, and the folded plan is tested against the full one on
generated rules. Its weak point: what a matching rule does is a list
kept by hand beside the evaluation (the `setvar`s), so an effect added
to the evaluation later is not seen by the analysis. None of the
inputs below was run.

- **RS-1 (fixed). A chain that names a collection is folded away**
  (`analysis.rs:1143-1210`, `Walk::run`): a chain whose first rule
  matches and has `initcol`, `setsid`, `setuid` or `setrsc`, and whose
  later rule never matches, is reported `NeverMatches` and left out.
  Evaluation runs those four actions on every match of a rule
  (`eval/actions.rs:73-76`). With a debug log below level 4 a later
  rule reads an unnamed collection. A walk that meets a selecting
  action is undecidable.
- **RS-2. A declared `TX` key set after the request headers phase**
  (`transaction/request.rs:305-326`, `analysis.rs:963-975`): the folded
  steps were computed without it. The nginx connector sets its keys
  before; the embedding API only says so in a comment.
- **RS-3. Settings are merged by four rules** (`properties.rs:342-380`,
  `audit_log/mod.rs:381-412`): `Settings`, `SecDefaultAction` and the
  debug log: `to` wins; the audit log and `SecUnicodeMapFile`: `from`
  wins; `SecResponseBodyMimeType`: union, with only `from`'s `Clear`
  read; `SecRemoteRulesFailAction`: not merged. One function serves a
  later load and a location inheriting its server, which need opposite
  rules. A server with `SecResponseBodyMimeTypesClear` and `text/html`
  wipes the `application/json` a location listed. Two operations
  (`inherit(parent)`, `extend(later)`). Owner decision; it includes E2.
- **RS-4. `SecRemoteRulesFailAction` is of one load**
  (`properties.rs:285`, `parser/settings.rs:372-375, 617`): `Abort` in
  one load does not reach a `SecRemoteRules` of a later load, whose
  failed download loads nothing and reports nothing.
- **RS-5. `merge` returns `Ok` when the properties failed to merge**
  (`mod.rs:218-230`): the reason only goes to `errors`, and an audit log
  failure skips the debug log merge.
- **RS-6. A failed load leaves half its rules and all its settings**
  (`phases.rs:21-36`): `append` checks and appends phase by phase.
  Check every phase, then append.
- **RS-7. A chain is named two ways** (`plan.rs:379-393` against
  `343-375`, `transaction/ctl.rs:75-83`): removal reads the first
  rule's id, tags and msg; target and action updates read each rule's
  own. CRS writes id and tags on the first rule only, so
  `SecRuleUpdateTargetByTag` and `ctl:ruleRemoveTargetByTag` never
  reach a chained rule. Changing it hides values from chained rules:
  owner decision.
- **RS-8. Tags: directives compare as written, `ctl` compares
  expanded** (`plan.rs:349-355`, `transaction/ctl.rs:68-70`): for
  `tag:'attack-%{tx.kind}'`, `SecRuleRemoveByTag attack-` removes the
  rule and `ctl:ruleRemoveByTag=attack-` does not. `msg_is` reads the
  rule's own `msg` after `SecRuleUpdateActionById` replaced it.
- Design: `Phase::Uri` can hold no rule, yet every `SecMarker` is copied
  into it and `Phase::EVALUATED` exists to step around it (six phases);
  the `TX` keys the folded plan relies on are a by-product of the lint
  pass (`analysis.rs:1217-1317`; a `tx_use(plan)` with the reason it is
  complete as its doc); `on_chain_match` rebuilds
  `Link::added_actions()` by hand; "is this marker among the steps" is
  written three times; `merge_properties(from, to)` is an associated
  function in the C++ argument order; the reader of `unicode.mapping`
  sits in `properties.rs`.
- Dead or for tests only: `Default` of `analysis::Config`;
  `removes_id(impl Into<Option<Id>>)` and an identity closure in
  `exceptions.rs`; `RuleReport::removable`, `Report::final_value`,
  `Report::rule`; `file_name` and `line_number` of a marker, held seven
  times; `crs_dir` and `crs` twice in the tests.
- Comments: the doc of `add_path` sits on `impl Path`; five loaders say
  "the number of rules loaded" where a chain counts once and a marker
  seven times.
- Performance only: `SecDebugLogLevel 9` without `SecDebugLog` stops
  the folding, though nothing is logged (`plan.rs:235`).

## The advisories of 3.0.18 and of ModSecurity-nginx 1.0.5, 2026-12-15

libmodsecurity 3.0.18 (18 advisories) and ModSecurity-nginx 1.0.5 (12)
were checked against this code: what was the same here is fixed
(`MIGRATION.md`, "The advisories of 3.0.18"; `connectors/nginx/MIGRATION.md`,
"The advisories of ModSecurity-nginx 1.0.5"), and `UPSTREAM.md` has the
commits. What is left is the owner's to decide.

### U1. Decisions for the owner

- **`modsecurity_early_hints`.** With nginx's `early_hints` (1.29.0 and
  later), the headers of a `103` of a backend reach the client past the
  rules and the audit log (reproduced: a header a phase 3 rule denies
  was in the 103). The C module 1.0.5 has a new directive,
  `modsecurity_early_hints drop | pass` (default `drop`), with a warning
  at configuration time. A directive is part of the contract.
- **A response the backend compressed.** It is given to the rules
  compressed, so no rule on `RESPONSE_BODY` reads its text (reproduced:
  a gzip body with a text the rules deny reached the client). The C
  module 1.0.5 passes no such body to the library and documents a phase
  3 rule that refuses these responses. Options: the same; a rule in
  `modsecurity.conf-recommended`; or decompress `gzip` and `deflate` in
  the body filter, which neither project does.
- **Three changes of this check that do less than before**, each
  because a test of 3.0.18 reads it:
  - `@ipMatch` with a NUL byte in the value: a rule that is not negated
    looks up the part before the NUL again (`967ae2c`; the owner had
    approved the opposite on 2026-12-08).
  - A request over `SecRequestBodyLimit` with `SecRequestBodyAccess
    Off` is not refused by the engine: a body no rule is given has no
    limit (`6a51e3f`). nginx's `client_max_body_size` is the limit then.
  - One case of upstream's tests is edited: `SecRule IP:/x(/` is refused
    when the rules load, where 3.0.18 loads it (`e0659ad`).
- **`SecResponseBodyAccess On` without `SecResponseBodyLimit`** now has
  the limit of v2, 512 KB, and rejects (403) a larger response of an
  inspected type unless `SecResponseBodyLimitAction ProcessPartial` is
  set (`6a51e3f`). `modsecurity.conf-recommended` sets both.
- **The version this code says it is.** The library reports `3.0.17`
  and the connector `ModSecurity-nginx v1.0.4`
  (`MODSECURITY_NGINX_WHOAMI`), in the audit log and to `msc_who_am_i`.
  It now passes the tests of 3.0.18.

### U2. Not tried

- A request body file that cannot be read (it needs a worker out of
  descriptors): the code answers 500; no test.
- `TRACE` and `CONNECT` with a body and an `error_page`; `post_action`
  after a client that left in the middle of the body.
- A FastCGI, uwsgi or gRPC backend; the `slice` and `gzip_static`
  modules (the test nginx is built without them).
- The module's own Perl tests (`tests/*.t`), which are read for their
  cases and not run.
