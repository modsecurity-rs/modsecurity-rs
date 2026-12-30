# Open review findings

The findings of the code reviews that are still open, one line each, under
the id their review gave them (several ids where reviews found the same
thing), so that the commits and documents that cite an id still find it.
A fixed item is removed in the commit that fixes it, which names the id.
Reviews: 2026-12-01 (E, C, P, U), 12-07 (G, S), 12-10/11 (nginx under
load, S1-S5), 12-13 (R1-R3), 12-14 by crate (K1-K14), 12-15 (outside
reviews of two crates; the advisories of 3.0.18), 12-16 (the operators
again), 12-18 (the nginx connector, NGX-1.1 to NGX-2.4), 12-22 (found while writing the reference manual, MAN-1 to MAN-12). Their full text, and what became of each item, is in git: `git
show e94f39f:REVIEW.md`, `git log --grep=OP-2`. Paths are relative to the
heading's directory unless they start with `crates/`, `connectors/` or
`test/`; line numbers were checked on 2026-12-17.

## Bugs and gaps

### Engine (`crates/modsecurity/src/`)

- **UP-1** The OpenAPI validator reads an absolute-form request target its own way (`openapi/validate.rs`, `path_and_query`: the path after any `://`), where the rules read it with `OriginForm` (`transaction/request.rs`, since the 3.0.19 check): `http:/admin` is `/admin` for the rules and no path of the document for the validator. It errs on the safe side (an unknown path); it should take the path the transaction has.
- **R1 (seal)** An audit log entry that cannot be sealed is written empty and reported saved (`audit_log/format.rs:244-268`): return a `Result`.
- **TX-11** A step called twice (`process_uri` with a query string, `process_request_body`, `process_logging`) adds its data twice.
- **K4 (log time)** Quadratic at log time: a hidden argument of an XML body scans the body once per occurrence (`transaction/sanitize.rs`), and each rule message looks for every hidden value (16,000 arguments that match a rule with `sanitizeMatchedBytes`: 29 s; the 1,000 of the recommended `SecArgumentsLimit`: 0.2 s); `json_headers` and `Sanitize::hide` search linearly.
- **REQ-1** The offsets of the variables come from a running cursor (`vars.offset`) that each step moves by hand: `REQUEST_BODY`, `FULL_REQUEST` and `REQBODY_ERROR` are one byte before the body for a JSON, XML or multipart body, and at it for a URL-encoded one (the `+= 1` in `transaction/body.rs`; no test depends on it). Recording where the body starts once would remove the arithmetic; it changes `o<offset>` references in the logs only.
- **#2684 / #3109** Audit log parts J and K are a header and nothing (`audit_log/format.rs:186-196`); the doc of part I still says "not implemented" (`audit_log/mod.rs:128-136`).
- **#3204 / #2512** Only the last matching target of a rule is logged, while scores add per target (`eval/sec_rule.rs`).
- **VAR-4** The middleware holds the whole request body when no rule will see it (`middleware.rs:244-263`).
- **VAR-6** `ENV:/regex/` looks up a variable named like the regex (`variables/mod.rs:124-127`).
- **VAR-7** `RULE:key` is the one key compared with case: `%{RULE.ID}` is empty (`variables/rule.rs`).
- **VAR-8** `inspection`: an intervention with status 200 and no URL marks the transaction interrupted and loses its log line (`inspection.rs:62-68`, `transaction.rs:480-484`).
- **ACT-1 / R3 (find_resource)** `exec:` and `t:lua:` look for a relative script in the working directory, then `/`, never beside the rules file (`actions/exec.rs:16`, `actions/transformation.rs:44`); `find_resource` (`utils/system.rs`) returns the name unexpanded, and five operators load a resource in five ways.
- **ACT-3** A wrong literal `expirevar` (`expirevar:tx.foo=60`) loads and does nothing (`actions/expire_var.rs`).
- **ACT-4** `expirevar` and `setenv` split the expanded text: a `=` in the macro's value sets no expiry (`actions/expire_var.rs`, `actions/set_env.rs`).
- **ACT-5** `status` accepts 0..=65535 (`status:0` reaches nginx as `NGX_OK`), `severity` 0..=255 (`actions/status.rs`, `actions/severity.rs`); a load error refuses configurations that load today.
- **ACT-7** `m.getvar("ARGS:a.b")` is unknown: the first `.` wins over the `:` (`lua/lookup.rs`).
- **ACT-10** `ctl:ruleRemoveTargetById=1;ARGS:a;ARGS:b` drops the second target; `1;;ARGS` has the target `""`; `1;ARGZ:x` loads.
- **ACT-11** The record key goes into the storage key unescaped (`Record::key_of`, `crates/modsecurity-collections/src/record.rs`): with `setsid:%{REQUEST_COOKIES.sid}`, the id `victim::<app>::x` writes entries that a read of the record `victim` lists. To check.
- **PAR-2** A failed `SecRemoteRules` download is ignored unless `SecRemoteRulesFailAction Abort` (`loader/settings.rs:552-560`); the manual's default is Abort.
- **PAR-5** An unfinished chain loads without a word and is continued by the next `SecRule`, also of the next file (`loader/mod.rs`); `SecAction "...,chain"` is accepted.
- **PAR-6** "Rule id: N is duplicated" and "Disruptive actions can only be specified by chain starter rules" have no file and line (`loader/mod.rs:152-166`, `rule_set/phases.rs:30`).
- **PAR-7** `SecCookieFormat 2` drops its value; an unsupported directive with a value says "Invalid input".
- **PAR-8** A commented-out `#SecRule ... \` drops the next non-blank line. To check: the grammar changed on 2026-12-15.
- **RS-4** `SecRemoteRulesFailAction` is of one load: `Abort` does not reach a `SecRemoteRules` of a later load.
- **RS-9** `Include /etc/rules/*.conf` skips the files it cannot open without an error (`utils/system.rs`, `expand_env`): rules that silently are not there. An error would be a behaviour change of its own.
- **RS-5** A merge whose settings fail returns `Ok`, and an audit log failure skips the debug log merge (`rule_set/mod.rs:224-239`, `rule_set/properties.rs:344-346`); a behaviour change of its own ("Rules are built once" in `DESIGN.md`).
- **MAN-1** A `multiMatch` rule that starts a chain writes its log line at each match, also when the chain does not match (`eval/chain.rs`).
- **MAN-2** After `ctl:ruleEngine=Off` the rules that follow are still evaluated and their other actions run; only the disruptive ones stop. `SecRuleEngine Off` runs no rule.
- **MAN-3** `block` in a rule that continues a chain loads, where `deny`, `pass` and `allow` are load errors (`loader/mod.rs`).
- **MAN-4** An action that is not supported says so without a value (`Action: Append is not yet supported.`) and "Expecting an action" with one. `capture` and `multiMatch` in a `SecDefaultAction` load and do nothing.
- **MAN-5** `ctl:ruleRemoveById` takes one id or range, not a list; the target of a `ctl:ruleRemoveTarget...` cannot have a regex key or a key with a space. (See ACT-10.)
- **MAN-6** A `SecAction` needs no `id`, and two may have the same one.
- **MAN-7** The `status` of a rule that matched stays for a later disruptive action without one. To check.
- **MAN-12** The audit log directives of an outer level replace those of the inner one (`audit_log/mod.rs`, `merge`), the opposite of every other setting: a `location` cannot have its own audit log.
- **MAN-8** `REMOTE_USER` is empty unless the header starts with exactly `Basic `: the scheme is compared with case. To check.

### Request body (`crates/modsecurity-body/src/`)

- **BODY-2** A multipart body without a `Content-Type` is not parsed and reports no error (`crates/modsecurity/src/transaction/body.rs:156`).
- **BODY-4** Nothing bounds the parts or part headers during the parse; `SecRequestBodyNoFilesLimit` is compared after it.
- **BODY-6 / K2 2.4** XML into `ARGS`: with `SecParseXmlIntoArgs On` the body is parsed twice (`xml/processor.rs`).
- **BODY-7** Without `SecUploadDir`, upload files are made in `/` (`crates/modsecurity/src/transaction/body.rs:258-262`, `multipart/tmp_file.rs:41-45`).
- **BODY-9 / C13** A line that failed is tried again as the final boundary (`multipart/mod.rs:396-400, 613-621`).
- **nginx-246** An XML body above libxml2's lookup limit, likely because the body is given in one chunk (`xml.rs`). Not tested.

### Operators (`crates/modsecurity-operators/src/`)

- **OP-4** `@within`, `@validateUrlEncoding` and `@validateUtf8Encoding` record an offset outside the value (`within.rs`); the decision on OP-8 covers it.
- **OP-6** A schema or DTD is read at the first request that uses it, not at load (`crates/modsecurity-operators/src/validate_xml/`): a bad file matches every XML body. The test "XXE 2" needs the late load.
- **OP-9** `@verifySSN \d+` on n digits is n searches of the rest; the match limit is per search (`verify_number/candidates.rs`).
- **OP-17** Nothing bounds the time of a regular expression search. PCRE2 counts `SecPcreMatchLimit` anew at each offset a match may start at, so a pattern that reads to the end of the value from each of them takes the square of the length. With CRS 4.8.0 at paranoia level 1, 64 KB of `|` in a JSON string take 15 s; with 4.32.0, 64 KB of line ends take 1.7 s (6.5 s at level 4). libmodsecurity takes as long. Tried: a search in windows of offsets (`PCRE2_USE_OFFSET_LIMIT`) that looks at the clock between two of them gives the same answers, costs nothing measurable and stops after 21 to 53 ms with a budget of 20 ms.
- **OP-10** `@rbl` takes the first `getaddrinfo` entry: an AAAA first is no match (`rbl.rs:203`).
- **OP-13** `@validateDTD` and `@validateSchema` hold a lock for the whole validation (`crates/modsecurity-operators/src/validate_xml/`).
- **MAN-9** `@pmFromFile`: a phrase file with CR LF line ends. To check: the CR may stay in the phrase.
- **MAN-10** `@rxGlobal` with `capture` numbers the groups of every match in one sequence; `@fuzzyHash` takes a threshold of 0, which matches everything. To check against what a rule writer expects.
- **MAN-11** A macro in the parameter of an operator that does not expand macros is dropped from the parameter without a word.

### C API (`crates/modsecurity-capi/`)

- **CAPI-2** `msc_new_transaction_with_id` with an empty id makes a transaction with the id `""` (`src/transaction.rs:99-112`).
- **CAPI-3** `msc_request_body_from_file` takes the path as lossy text (`src/transaction.rs:200`).
- **CAPI-4 / C11** The ABI test checks names and the SONAME, not signatures or the layout of `ModSecurityIntervention` (`tests/abi.rs`).
- **K5** After a panic `msc_process_logging` is a no-op: no audit log entry.

### Native libraries (`crates/modsecurity-native/src/`)

- **R1 (libxml2 panic)** A panic in a libxml2 callback aborts the process (`libxml2/`: `deliver` and the callbacks of `elements.rs`): `catch_unwind` there. None is reachable today.
- **NAT-6** A single changed byte inside the LMDB file can kill each worker that writes to it, until the file is deleted: 6 of 300 files damaged that way at random. The check at the open (`read_through`) reads every page, and does not check what the nodes of a page say of each other. A file cut short, or with whole pages wrong, is replaced.
- **NAT-4** A failed first open of the store is kept for the life of the process (`lmdb.rs:73-80`, `crates/modsecurity-collections/src/backend/redb.rs:31-35`).
- **NAT-5** `CompileError` drops PCRE2's reason and offset (`regex.rs:27-30`).

### Collections (`crates/modsecurity-collections/src/`)

- **COL-1** A plain write to an expired, unread record keeps its stale state; a lone `expirevar` brings the old value back (`backend/sorted_file.rs`, `backend/in_memory.rs`).
- **COL-2** A read error in a walk ends the data without an error (`backend/lmdb.rs`, `backend/redb.rs`).
- **COL-5** Without `initcol`, `setvar:ip.x=1` is stored under the key `""` for every client (`collections.rs:24`).
- **S4 (redb)** Every write to a redb collection waits for the disk (`backend/redb.rs`): 144 requests a second against 33,000 for LMDB. A backend without the flush takes the wait away (`DESIGN.md`, "redb is the better file and the slower one").

### nginx connector (`connectors/nginx/src/`)

- **#3022 / #2273 / nginx-343 / nginx-206** With the request body not inspected nginx still reads and buffers it (`access.rs:285-310`); the engine no longer keeps it (6a51e3f).
- **S1** A phase 4 deny of a response whose body is not inspected still cuts the connection; over HTTP/3 the stream is reset after the 403.
- **S4 / S5** A location that answers in the rewrite phase (`return`, `rewrite ... redirect`) is not inspected; listed as known in `test/nginx/bypass.py`.
- **NGX-106-3** The 500s the connector answers with itself from its filters (a file buffer in a held response, `body_filter.rs`; a panic in a filter) do not set `Ctx::ended`: a `post_action` pass after one is served, and the 500 page is given to the rules as the response body. ModSecurity-nginx 1.0.6 marks them (dd366c1). Not tried: it needs a fault to be injected.
- **NGX-106-4 (not tried)** A cacheable response refused in the middle of its body (`SecResponseBodyLimitAction Reject`) is still written to the cache, since nginx goes on reading a cacheable upstream; each hit is inspected and refused again. 1.0.6 clears `u->cacheable`. And with `fastcgi_pass`, a page of an intervention that stalls leaves FastCGI's filter without its context (the C module returns `NGX_ERROR` there); see S5.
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

- **E2 / TX-1 / RS-3** Merge precedence: settings, `SecDefaultAction`, debug log: `to` wins; audit log, `SecUnicodeMapFile`: `from` wins (an nginx `location` cannot change its `http` block's audit log); mime types are a union, whose order of `Clear` is wrong: a `SecResponseBodyMimeTypesClear` of the outer configuration replaces the list of the inner one, and one of the inner configuration does not keep the types of the outer one out (`crates/modsecurity/src/rule_set/properties.rs:314-347`, `crates/modsecurity/src/audit_log/mod.rs:390-421`).
- **E3** `ctl:requestBodyProcessor=URLENCODED` does not undo a JSON or XML a rule chose (`Transaction::set_request_body_processor`, `crates/modsecurity/src/transaction/ctl.rs`). Proposed: the last one wins.
- **BODY-10** (`PLAN.md`) `remove_line_ends` keeps a header value that is only a line break.
- **K2 1.3** A broken multipart body gives no parts, not the ones read so far.
- **TX-9** The serial audit log and the index have the umask's mode, not `SecAuditLogFileMode` (`crates/modsecurity/src/audit_log/writer.rs`, `Writer::open`).
- **VAR-1 (rest)** `&ARGS|!ARGS:x` counts the excluded value too (`Target::evaluate`, `crates/modsecurity/src/variables/variable.rs`).
- **TFN-2** `t:utf8toUnicode` drops every NUL byte but a last one (`crates/modsecurity-transformations/src/utf8_to_unicode.rs:57-61`).
- **ACT-6** A Lua script that fails at request time is "no match", in the debug log only (`crates/modsecurity/src/lua/script.rs`).
- **COL-4** `MDB_DUPSORT`, kept for a file shared with C++: a 511-byte record limit and a read-delete-put per write.
- **CAPI-1** `msc_intervention` keeps the caller's `disruptive` and `url` fields where C++ sets them, and `log` is `""` where C++ gives NULL (`crates/modsecurity-capi/src/transaction.rs`).
- **PAR-3** An action of `SecRuleUpdateActionById` runs before the rule's own, so its disruptive action is not the last (`crates/modsecurity/src/eval/actions.rs`).
- **PAR-4** (`PLAN.md`) `capture` and `multiMatch` in `SecRuleUpdateActionById` or `SecDefaultAction` do nothing.
- **RS-7** Removal names a chain by its first rule, updates by each rule's own id and tags, so tag-based target updates never reach a chained CRS rule (`crates/modsecurity/src/rule_set/plan.rs`).
- **RS-8** Tags: the directives compare them as written, `ctl` expanded; `msg_is` reads a `msg` that `SecRuleUpdateActionById` replaced.
- **R2 (OpenAPI)** The crate's supported API (several items used by its tests only); version 3.2 loads; the violation names `percent_encoding` and `expected:(integer, null)` that rules match.
- **R2 (features)** The connector's `sanity-checks` and `ddebug` features: no test builds them (`connectors/nginx/Cargo.toml`).
- **R2 (removeWhitespace)** `t:removeWhitespace` deletes every 0xC2 byte (`crates/modsecurity-transformations/src/remove_whitespace.rs`).
- **INJ-7** The detections narrowed when the libinjection crate was written (listed in `MIGRATION.md`): not approved.
- **INJ-8** The license of the libinjection crate, `Apache-2.0 AND BSD-3-Clause`.
- **#3766** `SecDefaultAction` applies to earlier rules of its phase (`crates/modsecurity/src/rule_set/plan.rs:399`); a snapshot at load changes behaviour both ways.
- **#2970** `@verifySSN` refuses areas above 740; `test/test-cases/secrules-language-tests/operators/verifyssn.json` pins it.
- **#3694** The unit of `DURATION` (seconds with six decimals; `test/test-cases/regression/issue-1725.json`).
- **#2672** `chain` with `multiMatch` logs the matches of a chain that fails; CRS's nginx overrides expect it (942131).
- **#3554** A negated operator is logged without its `!` (`test/test-cases/regression/operator-rx.json` pins it).
- **Advisory (early hints) / nginx-407** The headers of a backend's `103` pass the rules; the C module 1.0.5 has `modsecurity_early_hints`, a new directive.
- **Advisory (compressed responses)** A compressed response is given to the rules compressed: as 1.0.5, a recommended rule, or decompress.
- **Advisory (narrowed checks)** Three checks do less, because tests of 3.0.18 read it: `@ipMatch` on a value with a NUL (967ae2c), no limit for a body with `SecRequestBodyAccess Off` (6a51e3f), `SecRule IP:/x(/` refused at load (e0659ad).
- **Advisory (512 KB)** `SecResponseBodyAccess On` without a limit now refuses a response over 512 KB unless `ProcessPartial` (6a51e3f).
- **Advisory (version) / NGX-2.4** The connector says `v1.0.4` (`connectors/nginx/src/context.rs:15`, `connectors/nginx/Cargo.toml`), while `UPSTREAM.md` has it checked against 1.0.5. (The library says 3.0.18 since 2026-12-19.)
- **NGX-106-1** A named location that serves the `error_page` of a deny (`error_page 403 = @app`, `proxy_pass` in `@app`) is given the denied request as it is, without its body, and a response denied in phase 3 is fetched again and sent (`test/nginx/bypass.py`, "ep403-named", known to fail). ModSecurity-nginx 1.0.6 ends the request again there with nginx's own page, unless that location has `modsecurity off` (GHSA-9mwg-4g8r-7jrf). Doing the same takes away the site's own page from a named location (`test/nginx/stress.sh` has one, `/named/`); recommended all the same, with `modsecurity off` in the named location as the way to keep the page.
- **NGX-106-2** Where `modsecurity off` is inherited from the server, a `post_action` or named location gets a request that a location with `modsecurity on` denied ("paoff", known to fail). 1.0.6 ends it there too and lets only an `off` written in the location itself opt out; that needs the configuration to record where the directive was written.
- **NGX-1.8** A response whose body is inspected is held until its end or `SecResponseBodyLimit`, which delays a stream. A switch per location (`modsecurity_response_hold off`, say) is a new directive; until then `connectors/nginx/README.md`, "Responses", says how to keep a stream out.

## Design

From reading; check against the code before changing.

### Crates

- **NGX-2.3** The connector has no unit tests (`test = false`: a test binary does not link without nginx). What in it does not need nginx is small (`LevelRules`, `next_step`); the rest is tested through nginx (`test/nginx/`).
- **R3 (JSON) / VAR-9** `JsonValue` is dropped recursively (`crates/modsecurity-body/src/json/value.rs`).
- **R3 (OpenAPI)** Violation names as literals in seven files of `crates/modsecurity-openapi/src`; the engine matches the operation twice a request (`crates/modsecurity/src/openapi/validate.rs`).
- **R3 (libxml2) / K2 1.5** The external-entity policy is thread-local (`crates/modsecurity-native/src/libxml2/mod.rs`).
- **C10** libxml2 structs transcribed by hand (`crates/modsecurity-native/src/libxml2/ffi.rs`); CI does not pin the libxml2 version.
- **K6** `SchemaError::Load` comes out as `Parse`; libxml2 linked twice; public items unused outside.
- **K7** `allow(dead_code)` on the record codec; the boot marker's failure names the data file.
- **K8 / S2 (second pass)** A hand-written UTF-8 check; C-shaped number checks.
- **K8 (second pass)** `Context` mixes settings with what a match records.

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
