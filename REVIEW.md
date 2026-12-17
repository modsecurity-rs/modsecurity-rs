# Open review findings

The findings of the code reviews that are still open, one line each, under
the id their review gave them (several ids where reviews found the same
thing), so that the commits and documents that cite an id still find it.
A fixed item is removed in the commit that fixes it, which names the id.
Reviews: 2026-12-01 (E, C, P, U), 12-07 (G, S), 12-10/11 (nginx under
load, S1-S5), 12-13 (R1-R3), 12-14 by crate (K1-K14), 12-15 (outside
reviews of two crates; the advisories of 3.0.18), 12-16 (the operators
again). Their full text, and what became of each item, is in git: `git
show e94f39f:REVIEW.md`, `git log --grep=OP-2`. Paths are relative to the
heading's directory unless they start with `crates/`, `connectors/` or
`test/`; line numbers were checked on 2026-12-17.

## Bugs and gaps

### Engine (`crates/modsecurity/src/`)

- **R1 (seal)** An audit log entry that cannot be sealed is written empty and reported saved (`audit_log/format.rs:244-268`): return a `Result`.
- **R1 (cookies)** The origins of the cookies after one without `=` are one too far (`transaction/request.rs:159-190`); `transaction/sanitize.rs` parses them right: one function for both.
- **TX-11** A step called twice (`process_uri`, `process_request_body`, `process_logging`) adds its data twice.
- **K4 (log time)** Quadratic at log time: a hidden argument scans the body once per occurrence (`transaction/sanitize.rs`); `json_headers` and `Sanitize::hide` search linearly.
- **#2684 / #3109** Audit log parts J and K are a header and nothing (`audit_log/format.rs:186-196`); the doc of part I still says "not implemented" (`audit_log/mod.rs:128-136`).
- **#3204 / #2512** Only the last matching target of a rule is logged, while scores add per target (`eval/sec_rule.rs`).
- **VAR-4** The middleware holds the whole request body when no rule will see it (`middleware.rs:244-263`).
- **VAR-6** `ENV:/regex/` looks up a variable named like the regex (`variables/mod.rs:124-127`).
- **VAR-7** `RULE:key` is the one key compared with case: `%{RULE.ID}` is empty (`variables/rule.rs`).
- **VAR-8** `inspection`: an intervention with status 200 and no URL marks the transaction interrupted and loses its log line (`inspection.rs:62-68`, `transaction.rs:480-484`).
- **K9 (names)** C++ accidents in names: `WEBAPPID` has an empty key, `REMOTE_USER` is keyed `REQUEST_HEADERS:Authorization`, `UNIQUEID`/`STATUS` display names make `ctl:ruleRemoveTarget*` miss `UNIQUE_ID`; `MATCHED_VAR_NAME` has the value's origin.
- **G7** `wrapping_sub` in `translate` needs a proof that no origin is smaller than the key (`variables/multi.rs:222`).
- **G13** The machine name is cut to 254 bytes to copy `snprintf` (`server_id.rs:22-25`).
- **ACT-1 / R3 (find_resource)** `exec:` and `t:lua:` look for a relative script in the working directory, then `/`, never beside the rules file (`actions/exec.rs:16`, `actions/transformation.rs:44`); `find_resource` (`utils/system.rs`) returns the name unexpanded, and five operators load a resource in five ways.
- **ACT-2** `m.setvar` stores a value up to its first NUL (`lua/api.rs`, `lua/lauxlib.rs`); also what `main` returns.
- **ACT-3** A wrong literal `expirevar` (`expirevar:tx.foo=60`) loads and does nothing (`actions/expire_var.rs`).
- **ACT-4** `expirevar` and `setenv` split the expanded text: a `=` in the macro's value sets no expiry (`actions/expire_var.rs`, `actions/set_env.rs`).
- **ACT-5** `status` accepts 0..=65535 (`status:0` reaches nginx as `NGX_OK`), `severity` 0..=255 (`actions/status.rs`, `actions/severity.rs`); a load error refuses configurations that load today.
- **ACT-7** `m.getvar("ARGS:a.b")` is unknown: the first `.` wins over the `:` (`lua/lookup.rs`).
- **ACT-8** `xmlns` removes the last character of an href that starts with a quote (`actions/xmlns.rs`).
- **ACT-9** The `SAFETY` comment of `new_state` does not hold: `load_file` loads unverified bytecode (`crates/modsecurity-native/src/lua.rs`).
- **ACT-10** `ctl:ruleRemoveTargetById=1;ARGS:a;ARGS:b` drops the second target; `1;;ARGS` has the target `""`; `1;ARGZ:x` loads.
- **ACT-11** The record key goes into the storage key unescaped (`compartment_key`, `crates/modsecurity-collections/src/lib.rs`): with `setsid:%{REQUEST_COOKIES.sid}`, the id `victim::<app>::x` writes entries that a read of the record `victim` lists. To check.
- **PAR-2** A failed `SecRemoteRules` download is ignored unless `SecRemoteRulesFailAction Abort` (`parser/settings.rs:552-560`); the manual's default is Abort.
- **PAR-5** An unfinished chain loads without a word and is continued by the next `SecRule`, also of the next file (`parser/driver.rs`); `SecAction "...,chain"` is accepted.
- **PAR-6** "Rule id: N is duplicated" and "Disruptive actions can only be specified by chain starter rules" have no file and line (`parser/driver.rs:152-166`, `rules_set/phases.rs:30`).
- **PAR-7** `SecArgumentSeparator a b` and `SecCookieFormat 2` drop their value; an unsupported directive with a value says "Invalid input".
- **PAR-8** A commented-out `#SecRule ... \` drops the next non-blank line. To check: the grammar changed on 2026-12-15.
- **PAR-9** `SecUnicodeMapFile a.map  20127` (two spaces) looks for `a.map `; a key that is not UTF-8 is changed silently (`parser/build.rs`).
- **RS-2** A declared `TX` key set after the request headers phase is missed by the folded plan (`rules_set/analysis.rs`); only a comment of the embedding API says so.
- **RS-4** `SecRemoteRulesFailAction` is of one load: `Abort` does not reach a `SecRemoteRules` of a later load.
- **RS-5** A merge whose settings fail returns `Ok`, and an audit log failure skips the debug log merge (`rules_set/mod.rs:224-239`, `rules_set/properties.rs:344-346`); a behaviour change of its own (`REFACTORING.md`).
- **RS-6** A failed load keeps the phases appended before the duplicate id, and its settings (`rules_set/phases.rs:21-36`).

### Request body (`crates/modsecurity-body/src/`)

- **BODY-2** A multipart body without a `Content-Type` is not parsed and reports no error (`crates/modsecurity/src/transaction/body.rs:156`).
- **BODY-4** Nothing bounds the parts or part headers during the parse; `SecRequestBodyNoFilesLimit` is compared after it.
- **BODY-6 / K2 2.4** XML into `ARGS`: the text of an element that has a child is dropped, attributes never become arguments (`xml.rs`); with `SecParseXmlIntoArgs On` the body is parsed twice.
- **BODY-7** Without `SecUploadDir`, upload files are made in `/` (`crates/modsecurity/src/transaction/body.rs:258-262`, `multipart/tmp_file.rs:41-45`).
- **BODY-9 / C13** A line that failed is tried again as the final boundary (`multipart/mod.rs:396-400, 613-621`).
- **nginx-246** An XML body above libxml2's lookup limit, likely because the body is given in one chunk (`xml.rs`). Not tested.

### OpenAPI (`crates/modsecurity-openapi/src/`)

Each is a place where the validator reads a request one way and a backend may read it another.

- **OAS-1** A `#` in the target hides the rest of the query (`crates/modsecurity/src/openapi/mod.rs:58`); the engine cuts `QUERY_STRING` the same way (`crates/modsecurity/src/transaction/request.rs:52`).
- **OAS-2** A repeated key is validated once (first or last), in four places (`params.rs`, `form.rs`).
- **OAS-3** Duplicate JSON keys: the last wins (`body.rs`).
- **OAS-4** Dot segments are path parameter values: `/files/../admin` is `/files/{a}/{b}` (`lib.rs`).
- **OAS-5** A schema without a top-level `type` gets its raw value parsed as JSON (`coerce.rs`).
- **OAS-7** A header parameter on several lines is validated line by line (`params.rs`).
- **OAS-8** XML: child elements and attributes under a scalar property are dropped (`xml.rs`).
- **OAS-9** With `explode` omitted a comma splits an array item (`params.rs`); pinned by the crate's tests.
- **OAS-10** The text `null` is the JSON null (`coerce.rs`); `nullable` adds `null` to an `enum` (`dialect.rs`).
- **OAS-11** `format` is never checked (`spec.rs`), where the docs and `error.rs` say it is.
- **OAS-12** YAML merge keys (`<<: *base`) are not applied (`spec.rs`).
- **OAS-13** A parameter with `content` instead of `schema` is checked for presence only (`spec.rs`).
- **OAS-14** `servers`: one without a path is dropped when another has one; only a variable's `default`; those of a path or operation are ignored (`spec.rs`).
- **OAS-15** A form body is decoded even after its content type was refused (the quadratic part is fixed, b2ebd2a).
- **OAS-16** `split_bracket_path` drops what follows a `]` (`form.rs:209`).
- **OAS-17** A path template with two parameters in a segment (`/files/{name}.{ext}`) does not load; not in the docs.
- **K3 (docs)** Not said: what is not validated (other bodies, undeclared parameters, `discriminator`, `security`), that each path segment is decoded, trailing slashes, `HEAD` as `GET`, the ignored header parameters.
- **K3 (to check)** Which regex engine `pattern` runs on, and what a hit backtrack limit answers.

### Operators (`crates/modsecurity-operators/src/`)

- **OP-4** `@within`, `@validateUrlEncoding` and `@validateUtf8Encoding` record an offset outside the value (`within.rs`); the decision on OP-8 covers it.
- **OP-6** A schema or DTD is read at the first request that uses it, not at load (`validate_schema.rs`, `validate_dtd.rs`): a bad file matches every XML body. The test "XXE 2" needs the late load.
- **OP-9** `@verifySSN \d+` on n digits is n searches of the rest; the match limit is per search (`candidates.rs`).
- **OP-10** `@rbl` takes the first `getaddrinfo` entry: an AAAA first is no match (`rbl.rs:203`).
- **OP-13** `@validateDTD` and `@validateSchema` hold a lock for the whole validation (`validate_dtd.rs:66`, `validate_schema.rs:125`).
- **OP-14** `@rbl` finds its provider by a substring of the zone (`rbl.rs:59-63`) and resolves with no timeout.

### C API (`crates/modsecurity-capi/`)

- **CAPI-2** `msc_new_transaction_with_id` with an empty id makes a transaction with the id `""` (`src/transaction.rs:99-112`).
- **CAPI-3** `msc_request_body_from_file` takes the path as lossy text (`src/transaction.rs:200`).
- **CAPI-4 / C11** The ABI test checks names and the SONAME, not signatures or the layout of `ModSecurityIntervention` (`tests/abi.rs`).
- **K5** After a panic `msc_process_logging` is a no-op: no audit log entry.

### Native libraries (`crates/modsecurity-native/src/`)

- **R1 (libxml2 panic)** A panic in a libxml2 callback aborts the process (`libxml2.rs`, `deliver` and the SAX trampolines): `catch_unwind` there. None is reachable today.
- **NAT-3** LMDB's reader table keeps its default of 126 slots; `MDB_READERS_FULL` is handled nowhere (`lmdb.rs`).
- **NAT-4** A failed first open of the store is kept for the life of the process (`lmdb.rs:73-80`, `crates/modsecurity-collections/src/backend/redb.rs:31-35`).
- **NAT-5** `CompileError` drops PCRE2's reason and offset (`regex.rs:27-30`).
- **K6 (PCRE2)** Allocation failures of PCRE2 objects are not checked on the fallback path (`regex.rs`).

### Collections (`crates/modsecurity-collections/src/`)

- **COL-1** A plain write to an expired, unread record keeps its stale state; a lone `expirevar` brings the old value back (`backend/stored.rs`, `backend/in_memory_per_process.rs`).
- **COL-2** A read error in a walk ends the data without an error (`backend/lmdb.rs`, `backend/redb.rs`).
- **COL-3** `resolve_key` is a prefix walk that keeps the exact key (`backend/stored.rs:262`).
- **COL-5** Without `initcol`, `setvar:ip.x=1` is stored under the key `""` for every client (`collections.rs:24`).
- **S4 (redb)** Every write to a redb collection waits for the disk (`backend/redb.rs`): 144 requests a second against 33,000 for LMDB.

### nginx connector (`connectors/nginx/src/`)

- **#3022 / #2273 / nginx-343 / nginx-206** With the request body not inspected nginx still reads and buffers it (`access.rs:304-330`); the engine no longer keeps it (6a51e3f).
- **S1** A phase 4 deny of a response whose body is not inspected still cuts the connection; over HTTP/3 the stream is reset after the 403.
- **S4 / S5** A location that answers in the rewrite phase (`return`, `rewrite ... redirect`) is not inspected; listed as known in `test/nginx/bypass.py`.
- **S5 / advisory (not tried)** No test covers FastCGI, uwsgi, gRPC, SCGI, the stream module, `slice`, `gzip_static`, `auth_request` with a body, a backend's own `206`, `TRACE`/`CONNECT` with a body and an `error_page`, an unreadable body file; the Perl tests of the C module are read, not run.

## Decided, not yet done

Decided by the owner on 2026-12-16 (operators), each to be its own commit with an entry in `MIGRATION.md`:

- **OP-1** A macro in the parameter of an operator that does not expand it is a load error.
- **OP-3** `@pmFromFile` drops a trailing `\r` and skips blank lines; other spaces stay part of the phrase.
- **OP-5** Invalid `@pm` content is a load error, and the phrases are split before the hexadecimal is decoded.
- **OP-7** The threshold of `@fuzzyHash` is 1 to 100, and a line of its file that is not a hash is a load error.
- **OP-8 / OP-12** `@rxGlobal` captures `TX:0` to `TX:9`. The offsets an operator records are ranges inside the value, merged and bounded in number; past the bound one range covers the first to the last, so that `sanitizeMatchedBytes` hides no less than before.
- **OP-15 / K8 (IP bytes)** `@ipMatch` and `@geoLookup` unmap `::ffff:a.b.c.d`, after it is checked what address nginx gives when it listens on both families.
- **OP-16** Without libxml2, `@validateDTD` and `@validateSchema` are a load error.

## For the owner to decide

Each changes what is refused, what a rule sees, a load or the C API.

- **E2 / TX-1 / RS-3** Merge precedence: settings, `SecDefaultAction`, debug log: `to` wins; audit log, `SecUnicodeMapFile`: `from` wins (an nginx `location` cannot change its `http` block's audit log); mime types are a union (`crates/modsecurity/src/rules_set/properties.rs:314-347`, `crates/modsecurity/src/audit_log/mod.rs:390-421`).
- **E3** `ctl:requestBodyProcessor=URLENCODED` does not undo a JSON or XML a rule chose (`crates/modsecurity/src/actions/context.rs:201-209`). Proposed: the last one wins.
- **BODY-1 / TX-3** Multipart fields skip `SecArgumentsLimit` and `ARGS_COMBINED_SIZE`: CRS 920390 cannot fire on multipart.
- **BODY-10** (`PLAN.md`) `chomp` keeps a header value that is only a line break.
- **K2 1.3** A broken multipart body gives no parts, not the ones read so far.
- **TX-9** The serial audit log and the index have the umask's mode, not `SecAuditLogFileMode` (`crates/modsecurity/src/audit_log/writer/mod.rs:37`).
- **VAR-1** A rule's own `!ARGS:x` is ignored by `ARGS:key`, `RULE`, `XML:/xpath` and `&VAR` (`crates/modsecurity/src/variables/variable.rs`).
- **TFN-1** A final `9` empties the output of `t:base64DecodeExt` (`crates/modsecurity-codec/src/base64.rs:130-133`).
- **TFN-2** `t:utf8toUnicode` drops every NUL byte but a last one (`crates/modsecurity-transformations/src/utf8_to_unicode.rs:57-61`).
- **ACT-6** A Lua script that fails at request time is "no match", in the debug log only (`crates/modsecurity/src/lua/engine.rs`).
- **COL-4** `MDB_DUPSORT`, kept for a file shared with C++: a 511-byte record limit and a read-delete-put per write.
- **CAPI-1** `msc_intervention` keeps the caller's `disruptive` and `url` fields where C++ sets them, and `log` is `""` where C++ gives NULL (`crates/modsecurity-capi/src/transaction.rs`).
- **PAR-3** An action of `SecRuleUpdateActionById` runs before the rule's own, so its disruptive action is not the last (`crates/modsecurity/src/eval/actions.rs`).
- **PAR-4** (`PLAN.md`) `capture` and `multiMatch` in `SecRuleUpdateActionById` or `SecDefaultAction` do nothing.
- **RS-7** Removal names a chain by its first rule, updates by each rule's own id and tags, so tag-based target updates never reach a chained CRS rule (`crates/modsecurity/src/rules_set/plan.rs`).
- **RS-8** Tags: the directives compare them as written, `ctl` expanded; `msg_is` reads a `msg` that `SecRuleUpdateActionById` replaced.
- **OAS-6** An operation without `requestBody` accepts any body (`crates/modsecurity-openapi/src/lib.rs`).
- **R2 (OpenAPI)** The crate's supported API (several items used by its tests only); version 3.2 loads; the violation names `percent_encoding` and `expected:(integer, null)` that rules match.
- **R2 (engine off)** With `SecRuleEngine Off` the rules of phase 0 still run (`crates/modsecurity/src/transaction/request.rs:21-40`).
- **R2 (Lua `modsec`)** The registry table published as the global `modsec` (`crates/modsecurity/src/lua/engine.rs:155-157`).
- **R2 (features)** The connector's `sanity-checks` and `ddebug` features: no test builds them (`connectors/nginx/Cargo.toml`).
- **R2 (removeWhitespace)** `t:removeWhitespace` deletes every 0xC2 byte (`crates/modsecurity-transformations/src/remove_whitespace.rs`).
- **INJ-7** The detections narrowed when the libinjection crate was written (listed in `MIGRATION.md`): not approved.
- **INJ-8** The license of the libinjection crate, `Apache-2.0 AND BSD-3-Clause`.
- **#3766** `SecDefaultAction` applies to earlier rules of its phase (`crates/modsecurity/src/rules_set/plan.rs:399`); a snapshot at load changes behaviour both ways.
- **#2970** `@verifySSN` refuses areas above 740; `test/test-cases/secrules-language-tests/operators/verifyssn.json` pins it.
- **#3782** Multipart: padding after the boundary (`--abc \r\n`), legal by the RFC, is "Invalid boundary".
- **#3694** The unit of `DURATION` (seconds with six decimals; `test/test-cases/regression/issue-1725.json`).
- **#2672** `chain` with `multiMatch` logs the matches of a chain that fails; CRS's nginx overrides expect it (942131).
- **#3554** A negated operator is logged without its `!` (`test/test-cases/regression/operator-rx.json` pins it).
- **Advisory (early hints) / nginx-407** The headers of a backend's `103` pass the rules; the C module 1.0.5 has `modsecurity_early_hints`, a new directive.
- **Advisory (compressed responses)** A compressed response is given to the rules compressed: as 1.0.5, a recommended rule, or decompress.
- **Advisory (narrowed checks)** Three checks do less, because tests of 3.0.18 read it: `@ipMatch` on a value with a NUL (967ae2c), no limit for a body with `SecRequestBodyAccess Off` (6a51e3f), `SecRule IP:/x(/` refused at load (e0659ad).
- **Advisory (512 KB)** `SecResponseBodyAccess On` without a limit now refuses a response over 512 KB unless `ProcessPartial` (6a51e3f).
- **Advisory (version)** The library says `3.0.17` and the connector `v1.0.4` (`connectors/nginx/src/context.rs:15`).

## Design

From reading; check against the code before changing.

### Engine (`crates/modsecurity/src/`)

- **R3 (ctl)** `ActionContext` setters mirror `ctl::Change` (`actions/context.rs`); `ParseXmlIntoArgs` exists twice.
- **R3 (response body)** `response_body_is_inspected` beside `response_body_inspected` (`transaction/response.rs:81, 108`).
- **R3 (engine off)** "Rule engine off" written at each `process_*`: one `rules_run()`.
- **R3 (request line)** `process_uri` and `add_request_header` are long and mix offset bases (`transaction/request.rs`).
- **R3 (phase::run)** A step is flattened with an empty chain as a dummy (`eval/phase.rs`).
- **R3 (LogProperties)** Three bits for a choice of two (`instance.rs:26`).
- **R3 (messages)** The two renderers of a rule message repeat themselves (`rule/message/`).
- **R3 (actions)** `capture`/`multiMatch` have an `evaluate` that cannot run; `Sanitize::name()` has an `unreachable!` (`actions/sanitize.rs:78`); `SetVar::evaluate` matches twice.
- **R3 (names)** `set_var::Collection`; `Chain { continued, is_continuation }`; `VariableSelector` beside `Selector`; one-letter parameters in `variables/`.
- **R3 (features)** Optional features are gated five ways; the lua way for all.
- **R3 (AuditLog)** `""` for "not set" beside `Option`; `pub` fields and setters; `path1`/`path2` (`audit_log/mod.rs`).
- **R3 (parser errors)** Four representations of a parse error (`parser/build.rs`, `parser/driver.rs`, `rules_set/mod.rs`).
- **R3 (plan)** `Link` built in two passes with placeholders (`rules_set/plan.rs`); an operator resolved by name twice (`parser/build.rs`).
- **R3 (analysis)** Pure operators as a list of names, four pairs of names for a skip, `Removal`'s `bool`, long `Walk::step` and `lint_rules` (`rules_set/analysis.rs`).
- **R3 (loaders)** Three loaders of a file, two of a remote rule set (`rules_set/mod.rs`, `parser/driver.rs`).
- **R3 (DebugLog)** `DebugLog: Any` only for tests (`debug_log.rs:16`).
- **R3 (Lua)** `&**t.borrow()` to log, a long `run_in` (`lua/api.rs`, `lua/engine.rs`).
- **R3 (io errors)** An `io::Error` reported four ways, without its reason in `utils/shared_files.rs:55`.
- **VAR-2** Three exclusion mechanisms; a rule's own `!X` compiled into the filter of `SecRuleUpdateTarget*` would remove VAR-1's cause. Large.
- **VAR-5** `!VAR` is a `Source` variant whose `evaluate` should not run (`variables/variable.rs:72, 179`).
- **K4** `Writer::Parallel` opens two files and writes one (`audit_log/writer/mod.rs:24, 45-46`); `ArgumentWriter` built field by field; `debug_log.rs` records a file name before the open succeeds.
- **K9** Computed variable names written twice (`variables/mod.rs`, `variables/computed.rs`); an exclusion regex compiled twice; `variables/computed.rs:88` says "first" and takes the last `Authorization`; `rustix` and `nix` have no reason in `Cargo.toml`.
- **K11** Ten action files in three groups of one behaviour; "decimal digits only" three times; small log wording.
- **K12** Log targets computed per chain match; `run_action(a, default_context: bool)`; per-match filters; `settings::directive()` rebuilt per directive; dead `Rule::severity()`, `impl Default for Driver`.
- **K14** `Phase::Uri` holds no rule but gets every `SecMarker`; the `TX` keys of the folded plan are a by-product of the lint pass; `merge_properties(from, to)` in the C++ order; test-only items in `rules_set/analysis.rs`.
- **K14 (performance)** `SecDebugLogLevel 9` without `SecDebugLog` stops the folding (`rules_set/plan.rs`).
- **C12** `parser_error_matches` accepts any error when the expected text names a syntax error (`bin/regression_tests.rs:184-188`).

### Crates

- **R3 (body)** `Flag` beside `Flags` (`crates/modsecurity-body/src/multipart/mod.rs:57, 192`); `Parsed` could return parts and anomalies as data; the C++ names `nfiles` and `op_parm` (`crates/modsecurity-operators/src/pm.rs`).
- **R3 (JSON) / VAR-9** `crates/modsecurity-body/src/json/reader.rs`: a long `parse` with one block six times; `JsonValue` is dropped recursively.
- **R3 (OpenAPI)** `(root, schema)` through about 30 signatures; paired `Option`s; `explode` as three states; violation names as literals in six files; all of `crates/modsecurity-openapi/src/spec.rs` `pub`; the engine matches the operation twice a request.
- **K3 (dead)** `Serialize` derives in `crates/modsecurity-openapi/src/error.rs`; `impl Default for CompiledSpec` (`crates/modsecurity-openapi/src/spec.rs:39`).
- **R3 (libxml2) / K2 1.5** A push API over whole input with five `unsafe impl Send`; the external-entity policy is thread-local (`crates/modsecurity-native/src/libxml2.rs:294-305`).
- **C10** libxml2 structs transcribed by hand (`crates/modsecurity-native/src/libxml2.rs`); CI does not pin the libxml2 version.
- **K6** `SaxParser` keeps a table libxml2 copies; a `SAFETY` comment says "only read"; `SchemaError::Load` comes out as `Parse`; libxml2 linked twice; public items unused outside.
- **R3 (VariableValue)** `byte_summary` is a cache slot whose meaning is its one caller's (`crates/modsecurity-types/src/variable_value.rs`).
- **K7** `Collections` has five `pub` fields; `allow(dead_code)` on the record codec; the boot marker's failure names the data file.
- **K8 / S2 (second pass)** `VerifyCC` duplicates `VerifyNumber`; a hand-written UTF-8 check; `Operator::Matcher` is `unreachable!` (`crates/modsecurity/src/operators/operator.rs:89`); C-shaped number checks; the names `resf`, `sequencial`.
- **K8 (second pass)** `Context` mixes settings with what a match records; the operator table does not enforce what it knows. (May be fixed: `every_operator_is_built`, `crates/modsecurity-operators/src/seclang.rs:190`.)
- **K10** `remove_comments` and `replace_comments` are one state machine twice; the escape tables of `jsDecode` and `escapeSeqDecode` twice (`crates/modsecurity-transformations/src/`). Check against the rework of 2026-12-15.
- **C18** `crates/modsecurity-seclang/src/setting.rs`: a hand-written longest-match engine beside the pest grammar.

### Performance

Not done (the profile of 2026-12-01 predates the work since: measure again first).

- **P3b** Slots for the `TX` names known at load; a rule's targets next to each other.
- **P8 (rest)** A macro expansion builds a list of values to read the first one.
- **P10** Tags allocated per matched rule.
- **P11** `&VAR` counts materialise the values.
- **P13** One allocation per `VariableValue`, not two.
- **P14** A literal prefilter for `@rx`, extracted at load. Risk high.

### Features asked upstream

- **U3** Regex targets in `ctl:ruleRemoveTarget*` (#3505, #911, #717, #2432, #716); `ctl:requestBodyLimit` and the other limits (#3330, #1933); libxml2's error in `REQBODY_ERROR_MSG` (#3678, #2565); id ranges and chain offsets in updates (#3297, #2508); `\u` in `t:escapeSeqDecode` (#3701); the DNS answer of `@rbl` (#3465); `deprecatevar` (#1944); `ARGS_RAW` (#3501); #2054, #3569, #2281.
- **U4** nginx: log level (nginx-205), PROXY protocol address (nginx-341), gzip request bodies (nginx-251).
- **U4 (not verified)** nginx-182, -331, -292, -227, -234, -400, #2816, #3038, #3037, #947, #902, #3587, #3586.
