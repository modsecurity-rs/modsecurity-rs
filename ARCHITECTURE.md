# Architecture

How the code is organised today and what happens to a configuration and
to a request. For why it has this shape and what was turned down, see
`DESIGN.md`; for what differs from the C++ library, `MIGRATION.md`; for
the changes to the Rust API, `CHANGELOG.md`; for the rules of working on
it, `CLAUDE.md`.

## The workspace

| Crate | Path | What it is |
|---|---|---|
| `modsecurity` | `crates/modsecurity` | The engine and its Rust API. No `unsafe` code. |
| `modsecurity-seclang` | `crates/modsecurity-seclang` | The SecLang language: a pest grammar, the directives, variables, operators and actions there are, and the values they take. Reads a configuration, in SecLang or in JSON, into typed statements. Knows nothing of the engine. |
| `modsecurity-operators` | `crates/modsecurity-operators` | The operators that only match (`@rx`, `@pm`, `@ipMatch`, `@detectSQLi`, ...), each a type with a constructor, written against a small `Context` trait. The engine builds the one a rule names (`src/operators/mod.rs`). |
| `modsecurity-transformations` | `crates/modsecurity-transformations` | The `t:` transformations, as functions on bytes: the variants of `Transformation`. The engine finds the one a rule names (`src/actions/transformation.rs`). |
| `modsecurity-codec` | `crates/modsecurity-codec` | Reading and writing byte strings that need not be text, for every other crate: encodings (`hex`, `url`, `base64`, the loop of the in-place decoders, the JSON writer of the logs), looking at bytes (`search`, `split`, `integer`, `ascii`, and the kinds of bytes a value has, `classes`) and text for messages (`log_text`, `io_error`). |
| `modsecurity-body` | `crates/modsecurity-body` | The request body processors: multipart, JSON, XML. Each is written against its own `Context` trait. The JSON reader (`json::reader`: gives the parts of a document one by one; accepts what yajl does and words its errors the same) is here, and small documents as a value (`json::value`). |
| `modsecurity-collections` | `crates/modsecurity-collections` | Values that expire, shared by threads or processes: a `Storage` of them (in memory, in memory that processes share, or in an LMDB or redb file), and the `Record` of one address, session, ... in it. The persistent collections (`IP`, `SESSION`, ...) are made of them. Which collections there are is the language's (`values::Persistent`); the engine has one storage for each, and makes the variables rules see of them (`src/variables/persistent.rs`). |
| `modsecurity-variables` | `crates/modsecurity-variables` | Variables that rules can match, for any program that has some: one value (`SingleVariable`), values under keys (`MultiVariable`), variables set by name (`NamedVariables`), a value of them (`VariableValue`, with its name and its `VariableOrigin`s) and which values are meant (`Selector`). It does not know which variables there are: the engine names them (`src/variables/table.rs`). |
| `modsecurity-log` | `crates/modsecurity-log` | The debug log as the crates write to it: the `DebugSink` trait and `debug_log!`, without any dependency. With the feature `file`, which the engine turns on, also the log itself (`DebugLog`) and the files of the logs (`SharedFile`: whole records from threads and processes, and it follows a rotation). |
| `modsecurity-native` | `crates/modsecurity-native` | Safe wrappers of the C libraries: PCRE2 (or, without the feature `pcre2`, the Rust crate fancy-regex), libxml2, LMDB, Lua helpers, libc. Its `testing` module has the C functions the tests compare with (libfuzzy too, with its `libfuzzy` feature). With `modsecurity-capi` and the nginx modules, the only places with `unsafe`. |
| `modsecurity-capi` | `crates/modsecurity-capi` | The C API (`msc_*`) over the engine: builds `libmodsecurity.so.3`. |
| `modsecurity-nginx` | `connectors/nginx` | The nginx module. It uses the engine's Rust API directly, not the C API. |
| `libinjection` | `crates/libinjection` | SQL injection and XSS detection, in Rust, used by `@detectSQLi` and `@detectXSS`. |
| `modsecurity-openapi` | `crates/modsecurity-openapi` | Validation of a request against an OpenAPI 3.0 or 3.1 document, for `SecOpenApiSpec` (the engine's `openapi` feature). Knows nothing of the engine. |
| `jwt-verifier` | `crates/jwt-verifier` | Verification of a signed JSON Web Token with the keys of a JWK set, for `SecJwt` (the engine's `jwt` feature). Knows nothing of the engine. |
| `client-fingerprint` | `crates/client-fingerprint` | JA3 and JA4 of a TLS ClientHello, and the fingerprint of how a client opens an HTTP/2 connection, from the bytes it sends. |
| `nginx-common` | `connectors/nginx-common` | What the two nginx modules share: the log, panics in a function nginx calls, strings, Rust values in an nginx pool. |
| `nginx-fingerprint` | `connectors/nginx-fingerprint` | An nginx module that gives the fingerprints of `client-fingerprint` as nginx variables, without patches to nginx or OpenSSL. It does not use the engine. |
| example | `examples/axum` | An axum server behind the tower middleware. |

Dependencies point one way. `native`, `codec` and `log` are at the
bottom, on nothing (but `log` with its feature `file`, which is on
`codec`), and so are `openapi`, `jwt-verifier`, `libinjection` and
`client-fingerprint`. The crates of the stages use those only:
`transformations` is on `codec`; `variables` and `collections` on
`native`; `body` on the first three; `operators` on the first three and
`libinjection`; `seclang` on nothing. The engine binds them: it is on all
of these but `libinjection` and `client-fingerprint` (on `openapi` and
`jwt-verifier` with the features `openapi` and `jwt` only), and finds what a name of the language
(`OperatorName`, `TransformationName`, `VariableName`) is in the crate
that has it. `capi`, the nginx connector and the axum example are on the
engine. `nginx-common` is on nothing; the nginx connector is on it, and
`nginx-fingerprint` is on it and on `client-fingerprint`.
`crates/modsecurity/tests/dependency_graph.rs` holds this graph and fails
when a crate gains or loses a dependency on another crate of the
workspace.

The root `Cargo.toml` is the workspace only. Below, a path that starts
with `src/` is in the engine, `crates/modsecurity/src/`.

The crates that hold rule logic (`operators`, `transformations`, `body`)
do not see a transaction. Each asks for what it needs through a small
trait, and the engine implements it (`operators::MatchContext`
for operators, for instance). That is what lets them be tested alone.

## From configuration text to a rule set

1. **Reading.** `modsecurity-seclang` reads the text into statements
   (`SecRule`, `SecAction`, settings, `Include`, ...) whose names and
   values are typed: a variable is a `VariableName`, an operator an
   `OperatorName`, an action an `ActionKind` with its value, a setting
   directive a `Setting` (each of the four lists is written once, in a
   macro of its module). An unknown name and a value of the wrong kind
   are errors here, as a missing quote is. `statements` reads one
   statement at a time, each when it is asked for, with the pest grammar
   (`seclang.pest`); a setting is read there as its keyword and the rest
   of its line, and `setting.rs` reads the value in the form of the
   directive. A file named `*.json` holds a configuration written in JSON
   (`docs/json-configuration.md`); the crate's `json` module reads it into
   the same statements.
2. **Building.** `src/loader/statements.rs` applies each statement: it makes
   the engine's variables (`src/variables/`), operator (`src/operators/`)
   and actions (`src/actions/`), and reports what only building them
   shows (a regular expression that does not compile, a missing file).
   `src/loader/settings.rs` has what each setting directive sets: a
   `match` over `Setting`, which the compiler checks covers them all.
   One load is a `Loader` (`src/loader/mod.rs`): it builds a
   `RulesBuilder` of its own (the rules of each phase and the
   properties) and keeps what only loading needs (the file names, the
   chain the next rule continues).
3. **The rule set.** A `RulesBuilder` (`src/rule_set/`) appends what
   each load that succeeded parsed, and merges `Rules` built elsewhere
   (`RulesBuilder::merge`, a parent level of a connector's
   configuration); `RulesBuilder::build` makes the `Rules` transactions
   run, which do not change. Their parts:
   - `phases.rs`: the rules, one list per phase. An entry is a chain of
     rules (a rule alone is a chain of one) or a `SecMarker`.
   - `properties.rs`: every setting (`SecRuleEngine`, body limits, audit
     log, debug log, unicode map, ...).
   - `files.rs`: where a load finds and reads the files its configuration
     names: those given in memory (`RulesBuilder::add_file`), then the disk.
   - `exceptions.rs`: what `SecRuleRemoveBy*` and `SecRuleUpdate*`
     directives say about rules.
4. **The plan.** A rule alone does not say what runs: default actions,
   updates and removals are separate directives. `plan.rs` works that out
   once per rule set, when it is built. For each phase it gives the steps (chain,
   removed rule, marker). A `ChainPlan` says whether the scores of the
   chain are removed (`SecRemoveScoreBy*`), and has a `Link` for each of
   its rules: the rule, its effective transformations, its targets, and
   its actions with those the rule set adds, in the order a match runs
   them. Removals by tag or message are
   decided here, with the text as written. Evaluation only looks at what
   a transaction can change (`ctl:`).

A rule (`src/rule/`) is a `Rule` with a `RuleKind`: `SecRule` (targets
and an operator), `SecAction`, or `SecRuleScript` (Lua, `src/lua/`). The
rules that `chain` joins are a `Chain`, a list. What a rule's actions say
about the rule (`id`, `phase`, `rev`, `ver`, `accuracy`, `maturity`,
`chain`, `capture`, `multiMatch`) are fields of the `Rule`; the ones that
do something are a `rule::Actions` (`src/rule/actions.rs`), kept in the
order they run. A text with macros
(`msg`, `logdata`, a `setvar` value, ...) is a `MacroString`, its
pieces of text and variables, expanded for the rule being evaluated (the
macros of `RULE` give its properties).

## A request

One HTTP exchange is one `Transaction` (`src/transaction.rs`). It borrows
the `ModSecurity` instance and the `Rules`, and holds:

- `http`: the exchange as reported (addresses, URI, bodies, status);
- `vars`: the variables rules inspect, one field per variable
  (`ARGS`, `REQUEST_HEADERS`, `MATCHED_VAR`, the `MULTIPART_*` flags, ...),
  declared once in `src/variables/table.rs` with the names rules and Lua
  find them by;
- `tx`: the variables rules set (`TX`);
- `records`: its record in each persistent collection (`src/records.rs`);
- `ctl`: what `ctl:` actions changed for this transaction;
- `eval`: the state of the rule evaluation (skips, markers, the chain
  being evaluated);
- `outcome`: the intervention and the rule messages.

Callers drive it in one of three ways:

- `modsecurity::inspection` (`src/inspection.rs`): stages as types
  (`Inspection` → `RequestHead` → `RequestBody` → `ResponseHead` →
  `ResponseBody`). Each step gives the next stage or `Blocked`. This is
  the API for Rust callers.
- `modsecurity::middleware` (`src/middleware.rs`, the `tower` feature): a
  tower layer written with `inspection`. The `http` feature adds methods
  that take `http::Request` and `Response`, and
  `Intervention::to_response`.
- `Transaction`'s own methods (`process_uri`, `add_request_header`,
  `process_request_headers`, ...): what the C API and the nginx connector
  call.

### From the exchange to variables

Whichever way it is driven, the exchange reaches the transaction as these
steps, in this order (`src/transaction/request.rs`, `response.rs`,
`body.rs`). Each fills variables; five of them then run a phase.

| Step | What it fills | Rules |
|---|---|---|
| `process_connection` | `REMOTE_ADDR`, `REMOTE_PORT`, `SERVER_ADDR`, `SERVER_PORT`, `UNIQUE_ID` | phase 0 |
| `process_uri` | `REQUEST_LINE`, `REQUEST_METHOD`, `REQUEST_PROTOCOL`, `REQUEST_URI_RAW`; from the target read in origin form (`OriginForm`): `REQUEST_URI`, `REQUEST_FILENAME`, `PATH_INFO`, `REQUEST_BASENAME`, `QUERY_STRING` and the query string's arguments | |
| `add_request_header`, for each | `REQUEST_HEADERS`; from `Authorization` `AUTH_TYPE`, from `Cookie` `REQUEST_COOKIES`, from `Content-Type` the body processor (`REQBODY_PROCESSOR`), from `Host` `SERVER_NAME` | |
| `process_request_headers` | | phase 1 |
| `append_request_body` | nothing yet: the body is kept, up to `SecRequestBodyLimit`, and only when a rule will see it | |
| `process_request_body` | the body parsed by its processor (the `Content-Type`'s, or one a rule chose with `ctl:requestBodyProcessor`): arguments, `FILES*` and `MULTIPART_*`, the `XML` document, `REQBODY_ERROR`; `REQUEST_BODY`, `FULL_REQUEST` | phase 2 |
| `add_response_header`, then `process_response_headers` | `RESPONSE_HEADERS`, `RESPONSE_CONTENT_TYPE`, `RESPONSE_STATUS`, `RESPONSE_PROTOCOL` | phase 3 |
| `append_response_body`, then `process_response_body` | `RESPONSE_BODY`, when the body is inspected (`SecResponseBodyAccess`, `SecResponseBodyMimeType`) | phase 4 |
| `process_logging` | | phase 5, then the audit log |

Every argument, wherever it comes from (the query string, a URL-encoded,
multipart, JSON or XML body), goes through `add_argument_at`
(`src/transaction/arguments.rs`): it applies `SecArgumentsLimit`, adds to
`ARGS` and `ARGS_GET` or `ARGS_POST`, and counts `ARGS_COMBINED_SIZE`. The
body processors (`modsecurity-body`) know nothing of the transaction:
each reports what it finds through a small `Context` trait (multipart,
XML) or a closure (JSON), which the transaction implements (`body.rs`).

A value records its origin: where it is in the request, counted from the
start of the request line, then the headers, then the body. Matches are
logged with it (`o<offset>,<len>`), and the audit log hides a value of a
`sanitize*` action at its origin (`src/transaction/sanitize.rs`). Only the
arguments of an XML body, whose places libxml2 does not give, are found
by their value.

### Variables

A variable is what a rule target names. `Variable::evaluate`
(`src/variables/variable.rs`) appends its values to a list, each a
`VariableValue`: a key, a value and its origins. There are four kinds:

- **Stored:** what the steps above fill, and nothing changes after: one
  field each of `TransactionVariables` (declared once in
  `src/variables/table.rs`). A `SingleVariable` has one value
  (`REQUEST_METHOD`); a `MultiVariable` has values under keys, in the
  order of the request (`ARGS`, `REQUEST_HEADERS`). `ARGS_NAMES`,
  `ARGS_GET_NAMES` and `ARGS_POST_NAMES` are the keys of `ARGS`, `ARGS_GET`
  and `ARGS_POST`, each with the origin of the name.
- **Set by rules** (`setvar`): `TX`, which goes away with the transaction
  (a `NamedVariables`), and the persistent collections
  (`IP`, `SESSION`, ...), which do not (the `modsecurity-collections`
  crate).
- **Matches:** `MATCHED_VAR` and the three like it. Each match of the rule
  being evaluated is recorded; the variables are built when they are
  read, and forgotten after the rule (`matches.rs`).
- **Computed when read:** `TIME*`, `DURATION`, `REMOTE_USER`, ...
  (`computed.rs`), `ENV` (`env.rs`), `RULE` (`rule.rs`) and `XML`, an
  XPath on the parsed document (`xml.rs`), all in `src/variables/`.

A target takes all the values of a variable, the ones under a key
(`ARGS:id`, the most recent first) or the ones whose key a regular
expression matches (`ARGS:/^id/`), without the keys it excludes
(`!ARGS:id`); `&ARGS` is how many there are. Keys are compared without
case.

### Transformations

A transformation (`t:lowercase`) is a function of a value alone: the
`modsecurity-transformations` crate has one module for each, and the 37
of them as an enum in `lib.rs`. It rewrites the value in place, and the ones that need
room write into a buffer the caller keeps from value to value. The
engine's `actions::Transformation` (`src/actions/transformation.rs`) adds
the scripts (`t:lua:`) and gives `t:urlDecodeUni` the map of
`SecUnicodeMapFile`.

A rule applies its transformations, in order, to each value of its
targets (`src/eval/sec_rule.rs`); `t:none` drops the ones before it, also
those of `SecDefaultAction`. The value is copied only when one changes
it. Which kinds of bytes a value has (a capital, `%`, `&`, ...) is read
once and kept with it (`VariableValue::classes`), and a transformation that cannot change a
value with those bytes is not run. With `multiMatch` the operator is run
on the value as it was and after each transformation that changed it;
otherwise once, at the end.

### Phases

A phase is a point in the exchange where rules run: request headers (1),
request body (2), response headers (3), response body (4), logging (5),
and connection (0, before the request line). `Phase` is the language
crate's enum: the order of its variants is the order the phases happen
in, and its number is the one rules write (`phase:2`).

Rules are run by `src/eval/`, apart from the rule set, which is only
what was loaded. For a phase, `eval::phase::run` walks the
plan's steps and handles what is not a rule's business: `skip`,
`skipAfter` and markers, `allow`, removed rules, and stopping after a
disruptive intervention.

### One chain

`src/eval/chain.rs` evaluates the rules of a chain in order until one does
not match; a rule alone is a chain of one. A `ChainRun` is what they
share: the plan of the chain, the transaction, and the message they all
write to. A `SecRule` (`src/eval/sec_rule.rs`):

1. Takes the targets from the rule's `Link`, minus what `ctl:` actions
   removed for this transaction.
2. Resolves each target to values (`Variable::evaluate`,
   `src/variables/variable.rs`).
3. Applies the `Link`'s transformations to each value.
4. Runs the operator on the result.
5. On a match: records it in the rule message and in `MATCHED_VAR*`, and
   runs the `setvar`s.

When every rule matched, the actions of each run, from the last rule to
the first (default actions of the phase, tags, updates,
`severity`/`logdata`/`msg`, the others, the disruptive action, which runs
only with `SecRuleEngine On`; `src/eval/actions.rs`). The message is then
logged as the first rule says.

A disruptive action writes the `Intervention` in the transaction's
outcome; the caller reads it after the phase.

### Operators

An operator (`@rx`, `@pm`, `@detectSQLi`, ...) is built once, when the
rules are loaded: `src/operators/mod.rs` (`build`) compiles its
regular expression, its phrase list or its IP set, or loads the file or
the database it names, and a configuration with one that cannot be built
does not load. While a rule runs, an operator is a function of the value
that answers whether it matches. What it may do besides is its `Context`,
which the engine implements (`src/operators/mod.rs`): expand a
parameter with macros for the transaction, set the captures of
`capture` (`TX:0` to `TX:9`), record where it matched, write to the debug
log. `!@op` negates the answer. `@inspectFile` and `@verifyChallenge` are
the engine's own, as they need the transaction. Before an operator runs,
a rule whose operator matches no value of ASCII letters and digits alone,
and whose transformations keep such a value as it is, skips such values
(`Link::skips_plain`).

### Actions

The actions of a rule (`src/actions/mod.rs`) are one enum, `RuleAction`,
and `RuleAction::run` says what each does to the transaction and to the
rule's message. What an action says about its rule (`id`, `phase`,
`chain`, ...) is a field of the `Rule` instead, and `t:` is a
transformation.

They run at two moments (`rule_set/plan/actions.rs` puts them in order,
once, when the rules are loaded):

- **On every match of the operator**, whatever becomes of the chain: the
  actions that name the record of a collection (`initcol`, `setsid`,
  `setuid`, `setrsc`), then the `setvar`s. For a `multiMatch` rule, what
  describes the match (`severity`, `logdata`, `msg`, `tag`) too: it has
  a message for each match.
- **Once the whole chain matched:** those of `SecDefaultAction` for the
  phase, the rule's tags, those `SecRuleUpdateActionById` adds, then the
  rule's other ones in a fixed order (`severity`, `logdata`, `msg`, the
  rest as written) and last the disruptive action.

A rule has one `severity`, `logdata`, `msg` and disruptive action; a
later one, or one of `SecRuleUpdateActionById`, replaces it. `block`
stands for the disruptive action of `SecDefaultAction`. The disruptive
actions (`deny`, `drop`, `redirect`, `challenge`, `allow`, `pass`) run
only with `SecRuleEngine On`; one that interrupts writes the
`Intervention` of the transaction, which the caller reads after the
phase, and `pass` clears it.

## What comes out

- **The intervention** (`src/intervention.rs`): a status or a redirect.
- **Rule messages** (`src/rule_message/`): one per reported match, as
  data (rule id, message, severity, tags, the variable that matched).
  `Transaction::rule_messages` has all of them; the server log callback
  receives the ones that do not interrupt. `text.rs` and `json.rs` render
  a message for the logs.
- **The audit log** (`src/audit_log/`): see below.
- **The debug log** (`DebugLog` of `modsecurity-log`): what `debug_log!` writes, by level.

### The audit log

The audit log (`src/audit_log/`) writes one entry per relevant
transaction, in the logging phase:

1. **Whether to write** (`AuditLog::save_if_relevant`): always with
   `SecAuditEngine On`; with `RelevantOnly`, when the response status
   matches `SecAuditLogRelevantStatus` or a rule message is to be audit
   logged. A `ctl:auditEngine` of the transaction overrides the
   configuration.
2. **The entry** (`format.rs`): the parts of `SecAuditLogParts` (A, the
   header, always), in the native format (sections `--boundary-A--` to
   `Z`) or as JSON. Parts listed in `SecAuditLogEncryptedParts` are left
   out of the entry in clear; in JSON, the whole entry is sealed with
   `SecAuditLogEncryptionKey` (`encryption/`) and added as `encrypted`.
3. **The writer** (`writer.rs`), opened once when the rules are loaded:
   serial (one file), parallel (a file per entry under
   `SecAuditLogStorageDir`, and an index line in `SecAuditLog`), or HTTPS
   (the JSON entry posted to the `SecAuditLog` URL).

The request and response are written as the transaction has them, with
what the `sanitize*` actions marked hidden (`src/transaction/sanitize.rs`):
an argument at its origin in the request, a header value whole, a cookie
at its place in the `Cookie` header; only an XML body's arguments are
found by their value. Past `SecArgumentsLimit`, what follows the last
argument taken is hidden whole. The rule messages hide the same values
wherever they show them.

## Where the boundaries are

- **`unsafe`** is only in `modsecurity-native` (calls into C libraries),
  `modsecurity-capi` (pointers from C callers) and the nginx modules
  (`connectors/nginx`, `connectors/nginx-common` and
  `connectors/nginx-fingerprint`: the C structures of nginx, and of
  OpenSSL for the fingerprints; the connector's handlers are safe code on
  top of `nginx.rs`). The libraries of the other crates, the engine's
  included, forbid it.
- **The C API** is a thin layer: `crates/modsecurity-capi/src/` has one
  file per C object (`modsecurity.rs`, `rules_set.rs`, `transaction.rs`,
  `intervention.rs`), each converting arguments and calling the engine.
- **The nginx connector** (`connectors/nginx/src/`): `nginx.rs` is a safe
  layer over nginx's types; `module.rs` is configuration; `access.rs`,
  `header_filter.rs`, `body_filter.rs` and `log.rs` are the handlers, one
  per point where nginx calls the module.

## Tests and tools

| What | Where | Run by |
|---|---|---|
| Unit tests: the functions of a file | in that file, or in `tests.rs` or `tests/` beside it when they are long; tests of a whole crate in its `src/tests/` or `tests/` | `cargo test` |
| Engine tests: rules on a request, through a transaction | `crates/modsecurity/engine_tests/` | `cargo test` |
| The original ModSecurity's regression and unit suites | cases in `test/test-cases/`, runners `src/bin/regression_tests.rs` and `src/bin/unit_tests.rs`, entry point `crates/modsecurity/tests/suites.rs` | `cargo test` |
| Comparison with the C++ library on CRS traffic (a report, not a gate) | `test/differential/` | `test/differential/run.sh` |
| OWASP CRS regression suite through nginx | `test/crs/` | `test/crs/run.sh` |
| Benchmarks | `test/benchmark/` | `run_library.sh`, `run_nginx.sh` |
| Fuzz targets (`seclang`, `seclang_syntax`, `json_config`, `transaction`, `body`, `openapi`, `jwt`, `libinjection`, `fingerprint`, `transformations`) | `fuzz/` | `cargo +nightly fuzz run` (`fuzz/README.md`) |
| A configuration checker | `src/bin/modsec-rules-check.rs` | `modsec-rules-check` |
| The encrypted parts of a JSON audit log, decrypted | `src/bin/modsec-audit-decrypt.rs` (the `audit-log-encryption` feature) | `modsec-audit-decrypt` |

## Where to look

| To change | Start at |
|---|---|
| A directive | `crates/modsecurity-seclang/src/` (the grammar, `setting.rs` for a keyword and a value), `src/loader/settings.rs` (what a setting does) |
| An operator | its name in `crates/modsecurity-seclang/src/operator.rs`; `crates/modsecurity-operators/src/<name>.rs`; how it is built in `src/operators/mod.rs` (`build`) |
| A transformation | its name in `crates/modsecurity-seclang/src/transformation.rs`; `crates/modsecurity-transformations/src/<name>.rs`; which is which in `src/actions/transformation.rs` |
| An action | its name and value in `crates/modsecurity-seclang/src/action.rs`; `src/actions/mod.rs` (the variant of `RuleAction` and what `run` does for it), made in `src/loader/statements.rs` |
| A variable | its name in `crates/modsecurity-seclang/src/variable.rs`; its values in `src/variables/` (`table.rs` declares the ones a transaction holds) |
| How rules of a phase are walked | `src/eval/phase.rs`, `src/rule_set/plan.rs` |
| How a chain and its rules are evaluated | `src/eval/chain.rs`, `src/eval/sec_rule.rs`, `src/eval/actions.rs` |
| Body parsing | `crates/modsecurity-body/src/`, `src/transaction/body.rs` (`crates/modsecurity-body/tests/data/multipart.trace` is the golden trace of everything the multipart parser reports) |
| Log output | `src/rule_message/`, `src/audit_log/` |
| The C API | `crates/modsecurity-capi/src/` |
| The nginx module | `connectors/nginx/src/` |
