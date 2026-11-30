# Code review, 2026-12-01

A review of `master` at `89cc4d8` for readability, design and performance,
plus a pass over the open issues of the upstream ModSecurity projects.
It is a list of findings: no code was changed. Ids (`E1`, `C4`, `P2`,
`U1`) are for referring to an item; within a section the items are ranked
by value.

How it was made: four independent passes (the engine in `src/`; the
crates, connector, tests and CI; a profile of the request path; the
upstream issues). The first two read the code and ran nothing. Items
already in `PLAN.md` (open questions, on hold, decided against) are not
repeated. When an item is done, record it in `REFACTORING.md` or
`MIGRATION.md` and remove it here; delete the file when it is empty.

## Where to start

**Bugs that affect what is inspected or stored**

1. **`SecRequestBodyAccess Off` skips every phase 2 rule** (U1, #2465; a known CRS bypass upstream). Small fix; same shape on the response side.
2. **LMDB/redb collections stop storing without a visible error** once the file is full; no map size is set, expired records are never swept, values over 511 bytes are refused (C1).
3. **A whole-collection target (`SecRule IP ...`, `&IP`) matches nothing**, and the storage backends disagree on key case and on the keyspace (C3).
4. **The last allowed upload is truncated** and sets `MULTIPART_STRICT_ERROR`; `FILES_TMP_CONTENT` loses its line breaks (C4).
5. **`@verifySSN` / `@verifyCPF` / `@verifySVNR` are quadratic** in the value, with no match limit (C2).
6. **A `SecRuleScript` after a chain starter runs outside the chain**, and the starter never matches (U1, nginx-213).
7. **Log forging**: a quote in request data closes the `[msg "..."]` field (U1, #3601).
8. **`setvar` from `SecDefaultAction` / `SecRuleUpdateActionById` counts once per rule, not per match** (U1, #3765, #3707).

**Design, by what it would simplify most**

1. Settings resolved once, with their defaults in one place (E1).
2. One body-processor type; one variable-key type; `SetVar` with a write target (E3, E4).
3. Parser errors as return values (E5); rule storage that holds `Arc<Rule>` (E8).
4. The hash multimap that reproduces libstdc++'s order: needed by one of its three users, 1,189 lines (C6).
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
strictness), C3 (collection key case and file format), C4 (upload limit),
C6 (the order in which a collection is visited).

## Engine design and readability (`src/`)

Read from the code; none of these was checked against the test suites, so
"behavior: none" means "as far as the code shows".

### E1. Settings keep "not set" into the request path; defaults live at the use sites
- **Where:** `src/rules_set/properties.rs:207-275` (`settings!`), `:39-54` (`ConfigSet`, `ConfigUnicodeMap`).
- **What:** `Settings` is all `Option<T>` because merging needs "unset", but request code reads it raw and applies the default itself.
  - Rule engine: `rule_engine_state() == Some(RuleEngine::Disabled)` / `Some(Enabled)` in 8 places (`transaction.rs:300,326`, `request.rs:138,217`, `response.rs:32,83`, `eval/actions.rs:80`, `inspection.rs:235`); `None` silently behaves as DetectionOnly.
  - Booleans with different defaults: `sec_response_body_access != Some(true)` (`response.rs:89`, `inspection.rs:234`), `sec_request_body_access == Some(false)` (`body.rs:185`), `sec_xml_external_entity == Some(true)` (`body.rs:330`).
  - Limits are `Option` plus a 0 sentinel: `request_body_limit.unwrap_or(0)` then `limit == 0 ||` (`transaction.rs:275-277`, `request.rs:243-247`); `upload_file_limit.unwrap_or(0)`, `upload_file_mode.unwrap_or(0)` (`body.rs:268-269`).
  - `sec_argument_separator: Option<String>` is validated as one character and then re-read as `.as_ref().and_then(|s| s.as_bytes().first().copied()).unwrap_or(b'&')` on every extraction (`transaction/arguments.rs:86-93`).
  - `ConfigSet { set, clear, value }` and `ConfigUnicodeMap { set, unicode_code_page, unicode_map_table: Option<..> }` carry hand-written `set` flags; `Transformation::transform` re-derives `config.set && config.unicode_code_page > 0` on every call (`actions/transformation.rs:42-45`). `ConfigUnicodeMap::load_config` returns `Err` but leaves a half-set map (`properties.rs:72-92`).
- **Change:** keep the `Option` layer for merging only; accessors that own the default (`rule_engine() -> RuleEngine`, `request_body_limit() -> Option<NonZeroU64>`, `argument_separator() -> u8`, ...) or a `Settings` resolved once with the plan. Unicode map: `Option<(u32, Arc<UnicodeMap>)>` from `UnicodeMap::load(file, page) -> Result`. Mime types: an enum (`Any` / `Listed(set)` / `Cleared`), which removes the private `ResponseType` re-derivation in `response.rs:55-68`.
- **Size:** M. **Behavior:** none (the audit log's `secrules_engine` text must keep its `None` case, `audit_log/format.rs:245`).

### E2. One merge, three precedences
- **Where:** `src/rules_set/properties.rs:328-371`, `src/audit_log/mod.rs:346-373`, `properties.rs:59-66`.
- **What:** in `merge_properties(from, to)` settings, debug log and default actions are "`to` wins"; `AuditLog::merge` and `ConfigUnicodeMap::merge` are "`from` wins". nginx merges child <- parent (`connectors/nginx/src/module.rs:506`), so a location's `SecRuleEngine` beats the server's, but the server's `SecAuditLog` / `SecAuditEngine` / `SecAuditLogParts` beat the location's. Inherited from C++, not in `MIGRATION.md` or `PLAN.md`. The signature is also the odd one out (associated fn `(from, to)`; every other merge is `&mut self, from`).
- **Change:** one precedence (the child's value wins); the audit log's scalar fields through the same `Option` merge; `fn merge(&mut self, from: &Self)`.
- **Size:** S-M. **Behavior:** yes (audit log and unicode map precedence across merged configurations): needs a decision and a `MIGRATION.md` entry.

### E3. Four enums for "the body processor"; `REQBODY_PROCESSOR` maintained by hand
- **Where:** `src/transaction.rs:57-71` (`RequestBodyType`, `RequestBodyProcessor`), `src/actions/ctl.rs:46-51` (`BodyProcessor`), `src/transaction/body.rs:14-38` (`Processor`), `src/actions/context.rs:173-190`, `request.rs:193-203`.
- **What:** one concept typed four ways and converted between them. The variable text travels as bytes next to the typed value (`cx.set_request_body_processor(RequestBodyProcessor::Json, b"JSON")`), so a caller can pass a mismatching name. `ctl:requestBodyProcessor=URLENCODED` sets the *type*, not the processor: after `=JSON` then `=URLENCODED`, JSON still parses while `REQBODY_PROCESSOR` says URLENCODED (`body.rs:30-36`). Without libxml2 a body chosen as XML silently falls back to the content-type processor (`body.rs:28-32`).
- **Change:** one `enum BodyProcessor { UrlEncoded, Multipart, Json, Xml }` with `name()`; `BodyProcessing { from_content_type, chosen }` with one `set_chosen(p)` that also writes the variable; effective = `chosen.or(from_content_type)`.
- **Size:** M. **Behavior:** only the JSON-then-URLENCODED case.

### E4. Variable selection: four selector enums, the key kept in a formatted name, `SetVar` holding a read target
- **Where:** `src/variables/mod.rs:29-35`, `src/variables/variable.rs:29-46,116-134,212,221,265-273`, `src/variables/persistent.rs:28-40`, `src/actions/set_var.rs:42-113`, `src/parser/build.rs:265-271,422`.
- **What:** callers format `"{}:{}"` and `Variable::new` re-splits it with `name.find(':').or_else(|| name.find('.'))`. `CollectionKey::Key` carries no key, and `All | Key` are the same arm in both places they are matched. A dynamic key gets the fake name `"TX:dynamic"`. `SetVar` stores a `Variable` only to call `write_target()` (an `Option`); the parser only ever builds it with `VariableSelector::Dynamic`, yet `evaluate` handles the impossible case twice (`set_var.rs:50-53,59,110`).
- **Change:** `Variable { collection, key: Key }` with `enum Key { All, Literal(String), Regex(Regex), Dynamic(RunTimeString) }`; `SetVar { target: WriteTarget { collection: Tx | Persistent(p), key: RunTimeString }, operation }` built by the parser. `write_target`, the `:dynamic` names and the dead branches go.
- **Size:** M-L. **Behavior:** none (check the `RESOURCE::regex(..)` naming quirk, `persistent.rs:19-24`, against the tests).

### E5. Parser errors travel through a field of the settings struct
- **Where:** `src/rules_set/properties.rs:285` (`parser_error`), `src/parser/driver.rs:111-156,166-170,186-210`, `src/parser/build.rs:35-38,131-141,163-165`, `src/rules_set/mod.rs:78-135`.
- **What:** `RulesSetProperties::parser_error: String` is both the driver's error channel and the rule set's accumulated error text, among the values that get merged. `parse_bytes` / `parse_file` / `add_sec_rule` return `bool` with the message pushed as a side effect; `build::Failed` is a unit struct documented as "the error is in `driver.rules.properties.parser_error`"; callers copy strings between the two `parser_error`s by hand (`rules_set/mod.rs:93,128,133`). Messages end inconsistently (one without `\n`, `driver.rs:121`).
- **Change:** `Driver::parse_* -> Result<(), String>`, `add_sec_rule -> Result<(), String>`, `Failed` carries the text; `RulesSet` keeps `errors: String` outside the properties. (A string carried out of band, not "typed errors": no conflict with PLAN.md.)
- **Size:** M. **Behavior:** none.

### E6. `HttpsClient` is the C++ object, and a failed `load_remote` loses its error
- **Where:** `src/utils/https_client.rs:50-97`, `src/rules_set/mod.rs:140-148`, `src/parser/settings.rs:467-480`, `src/operators/operator.rs:156-159`, `src/audit_log/writer/https.rs:11-25`.
- **What:** `new()`, `set_key`, `set_request_body`, `set_request_type`, `download() -> bool`, then read pub out-fields `content` / `error`; empty strings mean "none". `RulesSet::load_remote` returns `self.failed()` without adding `client.error`, so the `LoadError` may be empty (nginx and `msc_rules_add_remote` report that). `https::write` always returns `Ok(())` although its caller has a debug line for a failure (`audit_log/mod.rs:326-328`).
- **Change:** `fn fetch(agent, uri, Request { key: Option<&str>, body: Option<(&[u8], &str)> }) -> Result<Vec<u8>, String>`; `load_remote` records the error; the HTTPS writer returns it.
- **Size:** S-M. **Behavior:** error text of a failed remote load, one more debug line.

### E7. Actions: names stored inconsistently, validation done twice, a default arm that makes a `tag`
- **Where:** `src/actions/*.rs`, `src/actions/seclang.rs:66-79,87-92,152-229`, `src/actions/disruptive/allow.rs:26-34`, `src/actions/ctl.rs:155-160`.
- **What:** 21 action structs keep `name: String` "as written in the rule" only for the debug log (11 of them have no other field); nine others return a literal, so `DENY` logs as `DENY` and `MSG` as `msg`. `PLAIN` pairs an `Accepts` predicate with a `Build` fn that validates again (`allow`'s error arm is unreachable; `phase` and `severity` list their words twice). `plain(name, text)` receives the name and re-splits the text twice. `with_macros` ends in `_ => RuleAction::Tag(...)`: any unlisted name becomes a tag (`seclang.rs:76`).
- **Change:** `Action::name() -> &'static str`, canonical; unit actions become field-less; one `fn(Option<&str>) -> Result<ParsedAction, Refused>` per action (`Refused::NotThisValue` vs `Refused::Message`); `with_macros` matches `"tag"` explicitly.
- **Size:** M. **Behavior:** debug-log spelling of action names (`seclang.rs:251` asserts `"DENY"`).

### E8. Rule storage: `Arc<Entry>` forces an `expect`, a mutate-through-`Arc` walk, an off-by-one array
- **Where:** `src/rules_set/entry.rs:12-15`, `src/rules_set/plan.rs:31-33,50-56`, `src/parser/driver.rs:22-29,83-89,97-107,141-155`, `src/rules_set/marker.rs:5-18`, `src/rules_set/phases.rs:8-13,40-47`.
- **What:** `Step::Rule` holds `RuleEntry(Arc<Entry>)` whose `rule()` is `as_rule().expect("made from a rule")`. The driver re-finds "the last SecRule" for every chained rule (`LastRule { phase, index, depth }` -> `for_phase_mut` -> `Arc::get_mut` -> `as_rule_mut` -> `depth` hops). `Marker::new` sets a phase the caller overwrites. `[Vec<_>; NUMBER_OF_PHASES + 1]` in `RulesSetPhases` and `Plan` ("an eighth that stays empty"); `Phases::Uri` gets a list and a copy of every marker though no rule can be in it. `add_sec_rule` checks a duplicate id by scanning every phase list for every rule: quadratic in a CRS-sized load (a `HashSet<Id>` does it).
- **Change:** `enum Entry { Marker(Marker), Rule(Arc<Rule>) }` so the plan holds `Arc<Rule>`; the driver keeps the open chain head as an owned `Rule` until it is complete; arrays of `NUMBER_OF_PHASES`; `Marker::new(name, file, line, phase)`.
- **Size:** M. **Behavior:** none (`dump` prints one line fewer). Also the likeliest cause of the slower rule loading.

### E9. Lua objects are built in two steps and can exist unloaded
- **Where:** `src/lua/engine.rs:39-74,123-126`, `src/lua/mod.rs:36-50`, `src/rule/sec_rule_script.rs:5-21`, `src/parser/build.rs:190-197`, `src/rule/mod.rs:199-204`, `src/operators/inspect_file.rs:15-21,38`, `src/lua/api.rs:126-134`, `src/actions/transformation.rs:25-31`.
- **What:** `Lua` derives `Default` and has `new()` + `load(&mut self)`; `Script::new(name)` + `Script::init()` repeats it, duplicates the name and needs `Rule::as_rule_script_mut`. `SecRuleScript` and `exec` load through different paths with different checks. `Lua::run(t, s: &[u8])` uses an empty slice for "no argument". `InspectFile { file, script: Option<Lua> }` is an enum written as two fields. The Lua API builds `format!("t:{}", name)` only so `Transformation::from_name` strips the two bytes again (its only caller).
- **Change:** `Lua::compile(path) -> Result<Lua, String>` as the only constructor; `Script` built before `Rule::new`; `run(t, arg: Option<&[u8]>)`; `enum InspectFile { Script(Lua), Program(String) }`.
- **Size:** S-M. **Behavior:** none.

### E10. `RuleRun::log`: one decision as nested branches with the body repeated three times
- **Where:** `src/eval/rule.rs:127-157`, `src/rule/mod.rs:46-58`.
- **What:** `push(rm.clone()); if !rm.is_disruptive { server_log }` three times inside nested `if`s. The actual rule: EachMatch: `multimatch && save`; RuleEnd: `save && !continuation && !multimatch`; UnconditionalEnd: `!multimatch && (has_block || (save && !message.is_empty()))`. Written that way the asymmetry shows: a `SecAction` with `block` is logged even under `nolog`, and one with `log` but no `msg` is not.
- **Change:** `let emit = match point { .. };` plus one `fn emit`; state the `SecAction` rule in a comment or align it with `SecRule`.
- **Size:** S. **Behavior:** none for the restructure.

### E11. `EvalState::matched` is written and never read
- **Where:** `src/eval/mod.rs:32-33`, `src/operators/operator.rs:193-197`, `src/eval/rule.rs:76-80`; feeders `rx.rs:107`, `pm.rs:128`, `contains.rs:35`, `detect_sqli.rs:47` in the operators crate.
- **What:** documented as "used by the `capture` action", but capture goes through `set_capture` -> `TX`. Operators allocate a `Vec` per match to feed a list nothing reads.
- **Change:** remove the field, `clear_matched` and (or default) `Context::matched`.
- **Size:** S. **Behavior:** none.

### E12. Audit log results as `bool` / `Option<String>`, with a misleading success
- **Where:** `src/audit_log/mod.rs:290-334`, `src/transaction.rs:345-348`, `src/utils/system.rs:62-77`, `src/audit_log/writer/parallel.rs:57-58,83-84,92-93`.
- **What:** `save_if_relevant -> bool` returns `true` when the engine is off or the writer is missing, so `process_logging` logs "Request was relevant to be saved" for a transaction with the audit engine off. `create_dir -> Result<(), Option<String>>` can yield "Cannot save the audit log: " with an empty reason. `parallel::write` ignores a failed write of the entry and still writes the index line.
- **Change:** `enum Saved { Written, EngineOff, NotRelevant }` in a `Result`; a small error enum for `create_dir`; a failed entry write is an error.
- **Size:** S. **Behavior:** debug-log lines; no index line for an entry that was not written.

### E13. Engine state read back from rule variables as byte strings; `append_body`'s `bool`
- **Where:** `src/transaction/request.rs:222-224,276-278`, `src/transaction/response.rs:113-116,153-155`, `src/transaction.rs:241-243,269-314`, `src/transaction/body.rs:67-73,98-123,146-152`, `src/inspection.rs:231-237`.
- **What:** `request_body_limit_reached()` is `self.vars.inbound_data_error.value() == b"1"`. "Unset means 0" is patched at phase time; flags are `set(b"0", off)` / `set(b"1", off)` in 18 places. `append_body` returns `false` only for ProcessPartial (Reject and "dropped" both return `true`). `ResponseBody::is_inspected` restates the conditions of `process_response_body`. The `ArgumentWriter { .. }` literal is written three times.
- **Change:** a `bool` per direction; `SingleVariable::set_flag(bool, offset)`; an enum for what `append_body` did (the C API maps it); one `Transaction::response_body_inspected()`; one `ArgumentWriter` constructor.
- **Size:** S-M. **Behavior:** none.

### E14. Lua's lookup by name is a second, hand-written variable resolver
- **Where:** `src/variables/variable.rs:333-466`.
- **What:** `string_match_resolve` / `string_match_resolve_multi` are `if comp(..) else if ..` chains over TX/USER/SESSION/IP/GLOBAL/RESOURCE, written twice; `comp` duplicates `belongs_to_collection`; needless `to_string()`s; eight `#[cfg(feature = "lua")]`.
- **Change:** move to `src/lua/`, use `Persistent::parse` + the collection lookup, rename.
- **Size:** S. **Behavior:** none.

### E15. Two places bypass the plan or redo work per evaluation
- **Where:** `src/rule/mod.rs:275-287`, `src/variables/xml.rs:29-36`, `src/variables/env.rs:14-38`.
- **What:** `Rule::xml_namespaces` reads `exceptions.update_actions_by_id` itself although the rule's `Link` holds `update_actions`; each pair is copied twice. `env::evaluate` clones the `setenv` map and merges the whole process environment on every evaluation, also for `ENV:name`.
- **Change:** compile the namespaces into `Link`; for `ENV:name` look up the map, then `std::env::var_os`.
- **Size:** S. **Behavior:** none.

### E16. `DebugLog` (public trait) mixes the sink with its configuration
- **Where:** `src/debug_log.rs:13-35`, `src/rules_set/properties.rs:362-368`.
- **What:** an embedder implementing `DebugLog` must also implement `level`, `set_level`, `file`, `set_file`, because the merge reads the configuration through the trait object.
- **Change:** the trait keeps `write` / `write_ctx`; `SecDebugLog` / `SecDebugLogLevel` become settings and the stock file sink is built from them.
- **Size:** M. **Behavior:** none (Rust trait only).

### E17. Test helpers live in an action's module, twice over
- **Where:** `src/actions/block.rs:25-66` (`test_support`), `src/debug_log.rs:96`, `src/operators/operator.rs:269`, `src/transaction/body/tests/multipart.rs:3`.
- **What:** `crate::actions::block::test_support` is imported by the tests of eleven other actions and `transaction.rs`; two overlapping ways to capture the debug log; the same "load rules, run a request, status" helper rebuilt in `ctl.rs:86-101`, `rules_set/mod.rs:224-235`, `plan.rs` (three times), `block.rs` (twice).
- **Change:** one `#[cfg(test)] mod test_support` at the crate root with the capture log and `status_of(conf, request)`.
- **Size:** S.

### E18. Smaller items
- **`Rule` fields** (`src/rule/mod.rs:101-121`): six `pub` fields next to private ones with accessors. `Chain { continued, next, is_continuation }` allows `continued && next.is_none()`, handled at run time (`eval/sec_rule.rs:84-88`).
- **Tag queries** (`src/rule/mod.rs:257-270`): `has_tag` (as written) vs `contains_tag` (expanded): the names do not say the difference.
- **`RuleMessage`** (`src/rule/message/mod.rs:69-98`): `new` builds the reset state then calls `reset(true)`; `details(rm, t)` is an associated fn called as `Self::details(self, t)`.
- **`RulesExceptions`** (`src/rules_set/exceptions.rs:49-141`): `load` means `SecRuleRemoveById`, `contains` means "removed by id"; `emplace`; one `Arc<String>` per variable for the same tag.
- **Parser** (`src/parser/build.rs`): `setvar` returns `Res<Result<..>>` and is always `Ok(Ok(..))` (`:410-436`); `param` and `run_time_string` are the same loop but for `unescape_quotes` (`:287-316`); `RuleOperator::new(..)` then `op.negated = ..` on a pub field.
- **Stale comments:** `actions/transformation.rs:10-11` (a `Kind` that no longer exists); `eval/mod.rs:32`; `audit_log/mod.rs:290-292`; `transaction.rs:100` ("when known" for a field that starts at 200); `transaction.rs:148-149` (`creation_time_stamp` is CPU seconds).
- **C++ names left:** `Phases` for one phase; the `sec_` prefix on five settings; `rules_set_phases`, `rules_messages`; `global_ret`, `recursive_global_ret`; `resolved_pre`, `col_name_expanded`; `param2`; `SetENV` / `SetRSC` / `SetSID` / `SetUID` / `XmlNS`.
- **Visibility:** `EvalScratch` is `pub` with pub fields inside a `pub(crate)` state (`eval/mod.rs:45-52`).

### Checked and found fine
`inspection.rs` (typestate stages), `middleware.rs`, `intervention.rs` (`PendingIntervention`), `rules_set/plan.rs`, `rule/actions.rs`, `eval/phase.rs`, `actions/context.rs` and `MatchContext`, `run_time_string.rs`, `variables/table.rs`, `rule/id.rs`, `rule/property.rs`, `audit_log::Parts` and the `Writer` enum, `expire_var.rs`, and the typed errors `LoadError`, `SetupError`, `VariableError`.

## Crates, connector, tests and CI

Read from the code; nothing was built or run, and the DoS costs are estimates.

### C1. LMDB/redb collections fill up and then fail silently
- **Where:** `crates/modsecurity-native/src/lmdb.rs:50-88`, `crates/modsecurity-collections/src/backend/stored.rs:57-88`, `backend/lmdb.rs:21`, `backend/redb.rs:25`; consumer `src/transaction.rs:363`.
- **What:**
  - `Environment::open` never calls `mdb_env_set_mapsize`, so the file is capped at LMDB's default size (1 MiB by LMDB's documentation; not measured). `lmdb` is a default feature and wins over the in-memory backend.
  - `Stored` deletes an expired record only when that key is read again; the in-memory backend got a sweep for this, the stored ones did not. With `initcol:ip=%{REMOTE_ADDR}` and `expirevar`, clients seen once fill the file.
  - The database is opened `MDB_DUPSORT` (`lmdb.rs:74`) though `replace` never stores a duplicate; DUPSORT limits a value to the maximum key size (511 bytes), so longer values are refused.
  - Every failure becomes one level-1 debug line and "nothing stored" (`src/transaction.rs:363`): counters stop counting with no visible error.
  - The path is `./modsec-shared-collections`, relative to the working directory; `SecDataDir` is ignored.
  - Each expired key found in a walk is deleted in its own write transaction (`stored.rs:84-86`).
- **Change:** set a (configurable) map size; sweep expired records from writes, in one transaction; drop `MDB_DUPSORT` for new files or refuse oversize values with a clear error; report storage failures in the server log; honour `SecDataDir`.
- **Size:** M. **Behavior:** yes (records are stored that are refused today).

### C2. `@verifySSN`, `@verifyCPF`, `@verifySVNR` are quadratic in the value, with no match limit
- **Where:** `crates/modsecurity-operators/src/candidates.rs:47-56`, `crates/modsecurity-native/src/regex.rs:382-420`.
- **What:** `first_verified_in_a_suffix` calls `re.search_all(&input[from..])` for every byte offset; each call finds and copies every match of the suffix, with `None` as the match limit, so `SecPcreMatchLimit` does not apply. A 128 KB argument with no valid number costs about 128,000 searches over 64 KB on average (estimate: seconds of CPU per request).
- **Change:** stop a suffix at its first verified candidate without allocating per match; apply the match limit; preferably the linear scan `@verifyCC` uses (`first_verified`, `candidates.rs:17`), after deciding what `^`-anchored patterns should match.
- **Size:** M. **Behavior:** none for the lazy version.

### C3. Persistent collections: a whole-collection target matches nothing, and the backends disagree
- **Where:** `crates/modsecurity-collections/src/collections.rs:53-61`, `backend/in_memory_per_process.rs:176-200`, `backend/stored.rs:140-156`, `src/variables/variable.rs:219-223`.
- **What:**
  - For `SecRule IP "@rx ..."` or `&IP` the engine calls `binding.resolve(b"", app, ..)`; `compartment_key` makes that `<record>::<app>::`, never empty, so both backends do an exact lookup and find nothing. The "every key" branch is reachable only from tests (and would return every client's records).
  - Keys ignore case in memory but are exact bytes in LMDB/redb: `setvar:ip.Score` then `IP:score` works in one backend only. The contract test has no case test.
  - All five collections share one keyspace in the stored backends (the name is only for display): `SESSION` with id X and `IP` with key X are the same record.
- **Change:** `CollectionBinding::resolve_all` as a prefix walk; one case rule enforced in `compartment_key`; stored keys prefixed with the collection name; `contract::check` extended with all three.
- **Size:** M. **Behavior:** yes (whole-collection targets start matching; the file format changes).

### C4. Multipart: the last allowed upload is truncated, and `FILES_TMP_CONTENT` loses its line breaks
- **Where:** `crates/modsecurity-body/src/multipart/part.rs:409-483`.
- **What:**
  - The check `extract && limit != 0 && self.nfiles >= limit` (line 415) runs for every data buffer, but `nfiles` is incremented when a part's file is created. With `SecUploadFileLimit N`, the N-th file is "over the limit" from its second line: the rest is dropped and `MULTIPART_STRICT_ERROR` is set for a request with exactly N files. The one regression case uses single-line files.
  - The held-back line break is written to the temporary file (line 466) but not to `mpp.value` (line 479): `FILES_TMP_CONTENT` is the file without its CR/LF.
- **Change:** check the limit only when a part needs a new file; append the reserve to `mpp.value` too.
- **Size:** S. **Behavior:** yes (a request with exactly N files no longer sets the strict error: owner's approval; rules see more content).

### C5. The "safe layer" over nginx has safe methods that can invalidate the request
- **Where:** `connectors/nginx/src/nginx.rs:244,398,417,433,646`.
- **What:** `Request::finalize(&self)`, `run_phases(&self)` and `release_body_reference(&self)` can free the request pool while the same `Request<'r>` and its `&'r [u8]` slices stay usable; `add_cleanup` is a safe fn that registers an `unsafe extern "C" fn` with a raw pointer. Soundness rests on call order. `bytes()` guards null `ngx_str_t`s, but `for_each_header`, `complex_value` and `date_header` call `as_bytes()` directly (lines 174, 281, 546-549).
- **Change:** `finalize` / `run_phases` consume `self`; `release_body_reference`, `add_cleanup`, `read_body` become `unsafe fn` with a stated contract; one null-safe accessor everywhere.
- **Size:** M. **Behavior:** none.

### C6. `unordered_multimap.rs` (1,189 lines): one real user; the other two never hold duplicates
- **Where:** `crates/modsecurity-compat/src/unordered_multimap.rs`; users `src/variables/multi.rs:44`, `crates/modsecurity-collections/src/transaction.rs:14`, `backend/in_memory_per_process.rs:29`.
- **What:** `TransactionVariables::set` and every writer of `InMemoryPerProcess` do `find_mut` before `insert`, so keys are unique there; only a `#[cfg(test)] store` makes duplicates, and the `equal_range` loops serve a state production cannot reach. Only `MultiVariable` (`ARGS` and the like) needs a multimap. The file reproduces libstdc++'s bucket order (prime table, rehash policy, before-pointers) and then adds a second, seeded index to undo the quadratic cost of that layout. CLAUDE.md allows the visiting order to change.
- **Change:** (a) TX and the in-memory backend on a plain case-insensitive map; (b) as its own step, an insertion-ordered multimap (entries in a `Vec`, an index on the lowercased key), about 150 lines.
- **Size:** (a) S, (b) L. **Behavior:** the order in which a whole collection is visited (the suites and the differential would show what depends on it).

### C7. `json.rs` in compat: parser and writer are used; the tree is test-only
- **Where:** `crates/modsecurity-compat/src/json.rs:596-699`, `src/lib.rs:85`.
- **What:** `JsonValue`, `TreeBuilder`, `parse_tree` are used only by the test runners and three test modules, but ship in the production crate and through `modsecurity::internal`.
- **Change:** move the tree to `test/common` or behind a `testing` feature.
- **Size:** S. **Behavior:** none.

### C8. Test hooks living in production code
- `crates/modsecurity-operators/src/libinjection_adapter.rs:22,44,55,74`: `Detection::ParserError` and the thread-local overrides exist only for the unit suite; every `@detectSQLi` / `@detectXSS` evaluation reads a thread-local. Inject the detector from the unit runner instead.
- `crates/modsecurity-transformations/src/lib.rs:131,181-238`: a second name table (`PREFIX_NAMES`), `from_name_prefix` and the `Identity` variant; it matches by case-sensitive prefix and an unknown name silently does nothing. Lua goes through it (`src/lua/api.rs:127,134`), so a misspelt transformation in a Lua script is silently skipped.
- `in_memory_per_process.rs:81`: the test-only `store`.
- **Size:** M. **Behavior:** only Lua scripts with misspelt names (they get an error).

### C9. C API: `&mut` made from shared pointers without an exclusivity argument; strings overwritten
- **Where:** `crates/modsecurity-capi/src/modsecurity.rs:45,61`, `rules_set.rs:90,111,131,151`, `transaction.rs:336-346`, `intervention.rs:36-49`.
- **What:** `msc_set_log_cb`, `msc_set_connector_info`, `msc_rules_add*` / `merge` make `&mut ModSecurity` / `&mut RulesSet` while every live `CTransaction` holds `&'static` to the same objects; no SAFETY comment states that no transaction may be alive. `fill_from` / `fill_internal_error` assign `url` / `log` without freeing what the caller's struct held: after a failed transaction every `msc_intervention` call allocates a new log string over the old pointer.
- **Change:** state the exclusivity contract (or keep the callback behind interior mutability); free before overwrite, or fill the 500 once.
- **Size:** S. **Behavior:** none.

### C10. libxml2: hand-declared struct layouts and an unchecked minimum version
- **Where:** `crates/modsecurity-native/src/libxml2.rs:79-112,146-158,193-194,372,384`; `crates/modsecurity-native/build.rs`.
- **What:** `xmlParserCtxt` (leading members), `xmlError`, `xmlNodeSet`, `xmlXPathObject` and all of `xmlSAXHandler` are transcribed by hand and read/written through. The code needs libxml2 2.14 (`xmlCtxtGetOptions`), but `build.rs` emits a bare `rustc-link-lib=xml2` with no version probe: an older system library fails at link time.
- **Change:** the 2.14 context accessors where they exist; a pkg-config version probe; a pinned CI image.
- **Size:** M. **Behavior:** none.

### C11. CI gaps
- `fuzz/regressions/` is replayed only by hand: make each target's body a function and add a stable `#[test]` over the regression files.
- Nothing checks the exported `msc_*` symbols or the SONAME: a capi test comparing the cdylib's symbols with a checked-in list makes the ABI contract a gate.
- `examples/axum/tests/server.rs` is only linted; the connector has `test = false`, so its pure logic has no unit tests; `test/nginx/smoke.sh` is manual.
- The `body` fuzz target never sets `SecTmpSaveUploadedFiles` / `SecUploadKeepFiles` (the path of C4 is unfuzzed); the fuzz crate builds with default features and so uses LMDB (`fuzz/modsec-shared-collections`).
- **Size:** M.

### C12. The regression runner accepts more than it says
- **Where:** `test/regression/regression.rs:164-178,207-212,223-228,355-425`.
- **What:** `parser_error_matches` returns `true` for any produced error when the expected text mentions a syntax error. Removing `./modsec-shared-collections` before each test does nothing after the first test that uses a collection (the environment is a process singleton that keeps the unlinked file mapped); the redb file is not removed at all. The `automake` mode has no caller. `Outcome { passed, skipped, disabled }` is three booleans for one four-way state.
- **Change:** require the error to come from the syntax stage; namespace collection keys per test; delete the automake path; an enum.
- **Size:** S (may expose cases that pass by accident).

### C13. Sentinels and flag-encoded state
- **Multipart:** `Uploads::file_limit` / `file_mode` are `u32` with "0 when not set" (`multipart/mod.rs:95-97`); `value_offset` and `FilePart::offset` use 0 as "not set"; `unmatched_boundary: u8` holds 1 or 2; `initialized` / `cleaned_up` bools, and a `process` before `init` logs "no space left in the buffer" (`mod.rs:319`); `type Code = i32` with -1 to -19 (`content_disposition.rs:14`); `quote: u8` with 0 for none; `MultipartPart` carries six filename fields for every form field.
- **XML:** `parsing_ctx`, `parsing_ctx_arg`, `xml_parser_state` are three independent `Option`s; `init()` always returns `true`; `with_handler` papers over a missing state (`xml.rs:241`); the mode is re-asked on every chunk.
- **JSON:** `Json` keeps `containers`, `path`, `current_key`, `depth_limit_exceeded` across a `parse` that runs once; after an error the object is dirty.
- **`@rbl`:** `RblProvider::UnknownProvider` plus a `demands_password` that duplicates the provider.
- **Change:** `Option` / enum for each; build `Multipart` and `Xml` from the header or mode so "not initialized" cannot exist; JSON as a function with local state.
- **Size:** M. **Behavior:** none.

### C14. Stringly-typed interfaces and C++ names in crate APIs
- `Context::set_capture(group: &[u8], ..)`: `@rx` formats the number to text and eight callers pass `b"0"`; take a `usize` (`crates/modsecurity-operators/src/lib.rs:120,143`).
- `regex_search_error(pattern, match_limit: bool, op_name: &str)`: pass the `MatchError` and the operator.
- `SMatch { m_match, m_offset }` with `str()`, `SMatchCapture`, `pub pattern: String`, `MatchContext::create()` duplicating `new(None)` (`crates/modsecurity-native/src/regex.rs:29,50-66,185-200`).
- `KeyExclusions(pub Vec<..>)` with `to_omit`.
- **Size:** S.

### C15. Hand-written code where a dependency or std does it
- `crates/modsecurity-native/src/posix.rs:8-23` + `multipart/tmp_file.rs`: unsafe `mkstemp` with a hand-kept `created` / `keep` / `released` state machine; the `tempfile` crate gives the same name shape and delete-on-drop.
- `posix.rs:25-66`: `wordexp_t` declared by hand ("glibc layout"); check whether the `libc` crate declares it for the targets.
- `crates/modsecurity-operators/src/geo_lookup.rs:99-119`: an address is parsed with `getaddrinfo(AI_NUMERICHOST)` to reproduce a debug-log text that is no longer required; `IpAddr::from_str` would do (changes inputs such as `1.2.3` or `fe80::1%eth0`).
- Three copies of `c_str`: `modsecurity-compat/src/chars.rs:149`, `modsecurity-native/src/lib.rs:26`, `connectors/nginx/src/nginx.rs:36`.
- **Size:** M in total.

### C16. Pub surface larger than its users
- `crates/modsecurity-operators/src/lib.rs`: 34 `pub mod`; the engine uses `instantiate`, `Param`, `Context`, `Resources`, `Operator`, `match_message`, `seclang_operator`, `geo_lookup::GeoDb`, `libinjection_adapter`.
- `CollectionBinding::key` (`collections.rs:18`), `Multipart::reqbody_no_files_length` (`multipart/mod.rs:184`), `CollectionData`'s fields.
- **Size:** S.

### C17. nginx module: small items
- `module.rs:55-58`: two doc comments glued onto `pool_cstr`; the first describes a removed function.
- `module.rs:255,263,271,279`: the three `modsecurity_rules*` commands carry an `offset_of!` their setters ignore.
- `header_filter.rs:106`: the response protocol is "HTTP 2.0" or else "HTTP 1.1": an HTTP/3 response is reported as 1.1.
- `access.rs:124-127`: the state is `RequestBody::Read` before nginx is asked to read.

### C18. Lower-value notes
- `crates/modsecurity-seclang/src/value.rs`: a second, hand-written longest-match engine emulating the flex patterns of the setting directives, beside the pest grammar (L).
- `crates/modsecurity-operators/src/rx.rs:63-73`: an `@rx` with a macro compiles its pattern, with JIT, for every value it is applied to; once per rule evaluation would do.
- `in_memory_per_process.rs:188-190`: a loop-invariant `ke.to_omit(var)` inside the loop.
- `collections.rs:45`: `remove` calls `second_compartment` what every sibling calls `app`.
- `part.rs:261-263,314-318`: a duplicate part header is dropped from `MULTIPART_PART_HEADERS`, yet a folded line after it is appended to the first header of that name.

### Checked and found fine
`compat::json::parse` (iterative; name budgets bound growth), the multimap's index and erase fix-ups, `regex.rs` (subject padding, per-thread scratch, `search_all` advances), the LMDB wrapper's transaction and cursor lifetimes, the C API (`catch_panic` everywhere, fail-closed 500, `strdup`, null paths), multipart bounds and cursor arithmetic, the nginx context lifetime / `pool_move` / filter order / body-read accounting, `in_place::decode`, the seclang tree over pest, and the connector's rule-set merge (shares `Arc`s).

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
| 570 | 24% | `record_match` (`src/variables/table.rs:225-231`): 95 matches x 6 allocations (two `MultiVariable::set`, each an `Arc<Inner>`, a data `Vec` and `key.to_vec()`, `multi.rs:84,101-106`) |
| ~435 | 19% | TX values built as `VariableValue` (`crates/modsecurity-collections/src/transaction.rs:58`): 132 TX targets x 2, and 57 macro expansions x 3 (`run_time_string.rs:106-110`) |
| ~250 | 11% | `setvar` and its expansions (`src/actions/set_var.rs:44,51,97`) |
| 160 | 7% | `tag` on matched rules (`src/actions/context.rs:42,70`) |
| 154 | 6.6% | `t:utf8toUnicode`: a 4 x len + 1 buffer per call (`utf8_to_unicode.rs:26`) |
| ~130 | 5.6% | `&VAR` counts (`src/variables/variable.rs:235-239`) |
| 122 | 5% | transformation buffers (`src/eval/rule.rs:94,97,104,112`) |
| ~80 | 3% | match reference text (`sec_rule.rs:58`, `operators/operator.rs:202`) |
| ~60 | 3% | regex: padded subject copy and captures (`native/src/regex.rs:127,435`) |
| 47 | 2% | the `skipAfter` marker `String` (`src/actions/context.rs:127`) |

### Proposals, by expected gain (upstream PL1 / corpus PL4)

**P1. Skip transformations that cannot change the value; do not copy untransformed values.** *6-10%. Size M, risk medium-low.*
- Evidence: 98% of transformations at chain position 2 or later leave the value unchanged (933 of 949 per transaction; `jsDecode`, `htmlEntityDecode`, `cssDecode`, `removeNulls` 100%, `urlDecodeUni` 99.4%). 421 of 984 values have an empty chain and are still copied (`src/eval/rule.rs:88-97`, 2.5%). `src/actions/transformation.rs:43-46` re-reads the unicode-map setting on every call (0.9%).
- Change: one pass per value builds a byte-class mask (`%` / `+`, `&`, `\`, NUL, A-Z, >= 0x80, white space, `/`, ...); a transformation with a known trigger set is skipped when the mask has none of it, and the mask is rebuilt only after a transformation changed the value. When nothing in the chain can fire (and no `multiMatch`), the operator runs on the original bytes with no copy. This is a per-call skip, not a cache: nothing is stored or looked up. Trigger sets must be exact (`cmdLine`, `normalisePath`, `base64Decode` simply always run); compare masked against unmasked on generated inputs.

**P2. Record `MATCHED_VAR*` only when something reads it.** *5-6% / 3%, and 24% of the allocations. Size M, risk medium.*
- Evidence: `record_match` + `clear_matches` is 6.9%; set at `src/eval/sec_rule.rs:67` and cleared after every top-level rule (`src/eval/phase.rs:76-77`), so only the rule's own chain and actions can read it. The 44 paranoia `skipAfter` rules never do.
- Change: a plan-time flag on `Link`: does the rule, its chain or its actions mention `MATCHED_VAR`, `MATCHED_VARS`, `MATCHED_VAR_NAME`, `MATCHED_VARS_NAMES` (macros in operator parameters, `msg`, `logdata`, `setvar`, chained targets; a Lua rule in the chain counts as a reader).

**P3. TX lookups without building a `VariableValue`; a cheaper key compare.** *(a) 2-3%, (a)+(b) 4-6%. (a) S, low risk; (b) M.*
- Evidence: TX resolution 7.8%; 2.9% is a byte-wise `eq_ignore_ascii_case` (`crates/modsecurity-compat/src/unordered_multimap.rs:431`) and 1.4% the hash loop (`:417`); about 435 allocations. `%{tx.x}` builds a `Vec<VariableValue>` and a `VariableValue` just to copy bytes out (`src/run_time_string.rs:105-110`).
- Change: (a) macros and `setvar` read `tx.get()` and append directly; compare exactly first, then ignoring case. (b) TX names known at load (targets, macros, `setvar`) become slot indices.

**P4. Per-rule pre-check for `ctl:ruleRemoveTarget*`.** *3-4%. Size S, risk low.*
- Evidence: `targets` + `removes_target` is 4.7% (`src/eval/sec_rule.rs:39,146-151`, `src/transaction/ctl.rs:66-74`). CRS rule 941010 runs `ctl:ruleRemoveTargetByTag=xss-perf-disable;REQUEST_FILENAME` on ordinary requests; from then on every later rule compares each target name and each value's key with the list.
- Change: once per rule, find the ctl entries that apply to it (by id or tag); when none do, skip the per-target and per-value checks.

**P5. `t:utf8toUnicode` fast path.** *2.5-3%. Size S.* Return at once for an ASCII value; otherwise reserve `len`, not 4 x len + 1 (`utf8_to_unicode.rs:24-27`). Covered by P1, but a quick win alone.

**P6. Keep the debug level in the transaction.** *About 2%. Size S, no risk.* Every `ms_dbg!` goes through `Box<dyn DebugLog>` and two virtual calls (`src/transaction.rs:397-399`, `src/debug_log.rs:32`), about 5,000 times per transaction.

**P7. Skip `@rx` when the value is shorter than the pattern's minimum length.** *1.5-3%. Size S, no semantic risk.* 222 of 687 `@rx` runs (32%) have a subject shorter than PCRE2's own `PCRE2_INFO_MINLENGTH`; read it next to the capture count (`crates/modsecurity-native/src/regex.rs:282`) and answer "no match" before the FFI call.

**P8. `setvar` and macro expansion without temporaries.** *2-3% (shared with P3a). Size S-M.* `set_var.rs:44` `into_owned`, `:51` `name().to_vec()` for a static name, `:97` `to_string`; the stored `Vec` is replaced, not reused; a fresh `Vec` per expansion (`run_time_string.rs:101-106`).

**P9. `@pmFromFile`.** *1.5-3% / 1%. Size S.* 71 calls per transaction on about 21 bytes, mostly in aho-corasick's contiguous NFA (`crates/modsecurity-operators/src/pm.rs:85-89`; up to 2,201 phrases). Return early when the input is shorter than the shortest phrase (free); a DFA up to a size bound costs memory and load time, not measured.

**P10. Tags and the match reference only as needed.** *1-1.5%. Size S.* `tag` allocates 160 times per transaction for rules that are mostly `nolog`; borrow literal tags, and write the reference straight into the message.

**P11. `&VAR` counts without materialising values.** *About 1%. Size S.* A `count()` per source.

**P12. Jump to the marker instead of walking to it.** *1-1.5%. Size S-M.* 236 steps per transaction are skipped one at a time with a string compare (`src/eval/phase.rs:33-48`); the plan can map a marker to its step index per phase (keep the walk at debug level 9, for the "Skipped rule" lines).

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

- **#2465 `SecRequestBodyAccess Off` skips the phase 2 rules** (published by CRS as a bypass in 2021). Tested: with it Off, `SecRule REQUEST_URI "@contains evil" "id:1,phase:2,deny"` answers 200. `src/transaction/request.rs:227-230` returns before `evaluate_phase(Phases::RequestBody)`. Fix: skip only the body variables, always evaluate phase 2. Size S. The response side has the same shape: `src/transaction/response.rs:89-96` returns before the phase 4 rules when `SecResponseBodyAccess` is not On. **The most valuable item of this section.**
- **#3766 `SecDefaultAction` also applies to rules of its phase defined before it.** Tested. `Link::compile` reads the phase's final default actions for every rule (`src/rules_set/plan.rs:161-162`, transformations at `:180-183`). Fix: snapshot the defaults on the rule at load. Size M. Changes behavior both ways (an earlier `block` stops taking a later `deny`): owner's decision.
- **#3765, #3707 `setvar` from `SecDefaultAction` / `SecRuleUpdateActionById` runs once per rule, not per match.** Tested. `link.default_actions` and `link.update_actions` run only in `run_actions_on_chain_match` (`src/eval/actions.rs:43-54`), while the rule's own `setvar`s run per match. Size S-M. Anomaly counters in defaults and updates would count every match.
- **#2928 `SecRuleUpdateActionById` cannot replace `msg` / `logdata` / `severity`.** Tested: the rule's own value overwrites the update (`src/eval/actions.rs:52-65`). Size S-M.
- **nginx-213, #3108 `SecRuleScript` in a chain.** Tested: after a chain starter that does not match, the script still runs, and the starter is left without its continuation and never matches. `src/parser/build.rs:196` calls `Driver::add_rule` (`src/parser/driver.rs:93-95`), which never chains, does not check ids and does not reset `last_rule`. Also `src/eval/rule.rs:64-66` runs the script rule's `setvar`s before the script decides. Size M.
- **#2970 `@verifySSN` refuses area numbers above 740.** Tested: 750-12-3456 is not matched (`crates/modsecurity-operators/src/verify_ssn.rs:49`). Only 000, 666 and 900-999 are invalid today. Size S.
- **#2358 `xmlns` accepts only `http://` URIs.** Tested: `xmlns:foo=urn:example:ns` is a load error (`src/actions/xmlns.rs:27`; a unit test pins `https://` as refused). Size S.
- **#2210, #3131 `@rbl` is IPv4 only** (`crates/modsecurity-operators/src/rbl.rs:34,160-180`; `::1` is looked up as a domain). Size S-M.

**False positives and wrong values**

- **#3610 "Multiple boundary parameters" for `boundary=...;charset=UTF-8`.** Tested: a Firefox + Spring gateway header gets 400. `crates/modsecurity-body/src/multipart/content_type.rs:40-51` counts any `boundary` substring followed anywhere by `=`. Fix: count it only as a parameter name. Size S.
- **#3782 Multipart: RFC-legal padding after the boundary is refused.** Tested: `--abc \r\n` gives "Invalid boundary" (`multipart/mod.rs:472-478`). Relaxes a strict check: owner's decision. Size S.
- **#3694 `DURATION` is the process's CPU time, in seconds** (`src/variables/computed.rs:39`, `src/utils/system.rs:11`). Fix: monotonic elapsed time, in milliseconds as documented. Size S.
- **#3737, #3740 Lua:** `"none"` in a transformation list does not reset the earlier ones, an unknown name is silently ignored, `m.getvars` takes no transformations (`src/lua/api.rs:49,119-128`). Size S.

**Logging**

- **#3601 Log forging through an unescaped quote.** Tested: the URI `/a"] [x "y` in `msg:'m %{REQUEST_URI}'` gives `[msg "m /a"] [x "y"]`. `src/rule/message/text.rs:64-66,76-84`: only `rev` / `data` / `ver` / `tag` are escaped. Size S (check `misc-escaped-quote-after-macro-expansion.json`).
- **#2672 `chain` + `multiMatch` logs matches of a chain that fails.** Tested (`src/eval/rule.rs:127-153`, the `EachMatch` branch). Size S-M.
- **#3204, #2512 Only the last matching target of a rule is logged**, while scores add per target (`src/eval/sec_rule.rs:56-72`). Size M; high value for CRS tuning.
- **#3180, #2698 `log,noauditlog` writes nothing; `nolog,noauditlog` still logs a deny.** Tested. One `save_message` flag serves both (`src/actions/no_audit_log.rs:25`, `src/actions/log.rs:24`); the intervention is logged regardless (`connectors/nginx/src/intervention.rs:50`). Size S-M.
- **#2684, #3109 Audit log parts D, G, I, J, K are a header and nothing** (`src/audit_log/format.rs:116-119,145-149,159-170`): with the recommended `ABIJDEFHZ` the request body is never logged. Size M for part I.
- **#2777, nginx-230, #3368 Repeated headers are duplicate keys in the JSON audit log** (`format.rs:206-214,226-234`). Size S.
- **#2340 No time zone in the JSON audit log's `time_stamp`** (`format.rs:177`). Size S.
- **#2425 `SecResponseBodyAccess Off` still keeps and logs the response body** (`src/transaction/response.rs:74-76`, `format.rs:121`); it also costs memory. Size S.
- **#3554 A negated operator is logged without its `!`**; **#2278** a trailing `\x0a` in JSON `logdata`; **#3655** a raw code in "Invalid Content-Disposition header (-7)". Size S each.

**Resources and storage**

- **#3022, #2273, nginx-343 With `SecRequestBodyAccess Off` the body is still read, kept and parsed** (`src/transaction/request.rs:226,263-272`, `connectors/nginx/src/access.rs:131-158`). Size M.
- **#2354, #3394 The collections file is created in the working directory; `SecDataDir` is ignored** (`backend/lmdb.rs:21`, `backend/redb.rs:25`, `src/parser/settings.rs:330`). Size S-M. (See C1.)
- **#3325 `t:hexDecode` accepts bad input:** kept, because the unit suite expects `0z` -> `#`.

### U2. Open upstream, already fixed here

#3772, #3609 (exclusions case sensitive); #3750, #3252 (`\"` in operator parameters); #3742, #3733, #3735 (`%{RULE.*}`); #3741 (misspelled operator read as a prefix); #3740 part 2 (`t:lowercasefoo`); #3731, #3737 part 1 (Lua return value, Lua stack crash); #3708 (a pointer printed for an action name); #3695 (multipart data after the final boundary in a later chunk); #3563 (libxml2 writing to stderr); #3588, #2192, #3584 (`@ipMatch` lists); #3402 (audit log after a merge); #3053 (`ctl:ruleRemoveById` and SecAction); #3039 (regex keys of persistent collections); #2306 (non-atomic counters); #2145 (a bare `%`); #2041 (GeoIP after reload); #2400 ("Rule id: 0 is duplicated"); #2932 (a removed target is still transformed); #2766 (`SecUploadFileLimit` exclusive; tested with single-line files, see C4 for longer ones); #3138, #3054, #3215 (thread safety of the parser and the in-memory collections); #3308 (YAJL); #731 (GeoIP IPv6); #1509 (`htmlEntityDecode`); #1139 (another storage backend: redb); #3295 (`@rx` flags: the `regex-dollar-endonly` feature); nginx-365 (the quote in the component signature); nginx-409 (SIGSEGV with `error_page 413`); nginx-363 (`auth_request`).

### U3. Feature requests worth considering

- **#3505, #911, #717, #2432, #716 Regex (and macro) targets in `ctl:ruleRemoveTargetById/ByTag`.** `src/transaction/ctl.rs:66-74` compares names only; the plan already has regex exclusions for `SecRuleUpdateTarget*` (`plan.rs:205-210`). Size M. High value for CRS exclusions on JSON arrays.
- **#3330, #1933 `ctl:requestBodyLimit`, `ctl:requestBodyNoFilesLimit`, `ctl:responseBodyLimit`.** Size M. Needed by the CRS Nextcloud plugin.
- **#3678, #2565 libxml2's parse error in `REQBODY_ERROR_MSG`** (`crates/modsecurity-body/src/xml.rs:284-320` returns a fixed text). Size S.
- **#1968, nginx-121, nginx-351 Reopen the audit and debug logs** (logrotate with USR1). Size M; a new Rust API, and a C API addition would need approval.
- **#3297 Id ranges for `SecRuleUpdateActionById`; #2508 chain offsets for `SecRuleUpdateTargetById`.** Size S each.
- **#3701 `\u` / `\U` in `t:escapeSeqDecode`.** Size S.
- **#3465 `@rbl` captures the DNS answer.** Size S.
- **#1898 `sanitise*` actions (PCI users), #1944 `deprecatevar` (rate limiting):** both "not yet supported" (`src/actions/seclang.rs:165,188-192`). Size L / M.
- **#3501 The `ARGS_RAW` family.** Size M; depends on CRS adopting it.
- **#2054 The JSON audit log lacks the "Access denied" description; #3569 chained rules in the match message; #2281 a load-time warning for `@eq` with a non-number.** Size S-M.
- Not worth it here: #3347 (GBK JSON), #2645 (gRPC), #2506 (journald), #2167, #1996 (RE2), #2590 (WASM), #828 (`@rsub`).

### U4. nginx connector issues

**Apply here**
- **nginx-413** `Content-Length: 0` is not passed to the engine (`connectors/nginx/src/nginx.rs:574-578`, `n > 0`). Size S.
- **nginx-415** A `Connection` header is synthesized for HTTP/2 responses (`header_filter.rs:45-55`). Size S.
- **nginx-420** `Transfer-Encoding` / `Connection` are taken from `r->chunked` / `r->keepalive` before the chunked filter ran (`header_filter.rs:47-59`). Size M.
- **nginx-422** The rules see a relative `Location`. Size M.
- **nginx-401** HTTP/3: no `Host` header is synthesized for the rules, and the protocol is reported as "HTTP 1.1" (`access.rs`, `header_filter.rs:105`). Size S. Not tested (no HTTP/3 build).
- **nginx-412** `modsecurity_transaction_id` accepts extra arguments (`module.rs:284`): a directive change, owner's approval.
- **nginx-407** The headers of a 103 Early Hints response bypass phase 3. Not tested; low severity.
- **nginx-343, nginx-206** Skip body inspection / do not buffer the response (see #3022).
- **nginx-246** An XML body above libxml2's lookup limit: likely, the body is given in one chunk (`crates/modsecurity-body/src/xml.rs:379`). Not tested.
- Features: **nginx-205** configurable log level (fixed at `module.rs:396`), **nginx-341** PROXY protocol client address, **nginx-251** gzip request bodies.
- **nginx-254, #3357** A phase 4 block cannot change the status once the headers are sent; here the connection is closed mid-body. The limitation stands.

**Not verified:** nginx-182, nginx-331, nginx-292, nginx-227, nginx-234, nginx-400 (precedence of `modsecurity_rules` vs `modsecurity_rules_file`; see E2), #2816, #3038, #3037, #947, #902, #3587 / #3586 (SQLi bypass studies at the rule-set level).

