# Design decisions

The decisions that still shape the code, one short entry each: what was
chosen, why, and what was turned down when that matters to someone
tempted to change it. The full reasoning, the measurements and how each
change was checked are in the commit messages (`git log --grep`,
`git log -S`). The design log this file replaces is
`git show b4a5c91:REFACTORING.md`. `ARCHITECTURE.md` describes the code
as it is; `MIGRATION.md` lists the intentional behavior changes.

## Workspace and crates

**The crates split along the boundaries with C.** The engine
(`crates/modsecurity`) has `#![forbid(unsafe_code)]`, which no module can
lift. Calls into C libraries are safe functions of `modsecurity-native`.
The C API is `modsecurity-capi`, whose library target is still named
`modsecurity`, and it uses only the engine's public API. There is no
`[workspace.lints]` for `unsafe_code`: cargo would apply it to every
target, and the regression runner sets an environment variable, which is
`unsafe`.

**Crates depend on what they use, and a test holds the graph.**
`crates/modsecurity/tests/dependency_graph.rs` compares `cargo metadata`
with a table of allowed edges; a new edge is a change to the table, made
on purpose. A crate that grouped code by why it existed ("it reproduces
a C++ library": `modsecurity-compat`) was split among its users, because
every crate that needed one helper got all of it.

**Fat LTO with one codegen unit.** Without LTO the first split cost 1-2%
of throughput (calls into other crates were not inlined), and thin LTO
left later splits about 1% slower. Whole-program optimization makes crate
boundaries free. A release build takes about 30 s.

**State belongs to the object that owns it, not to the process.** A log
keeps an `Arc<SharedFile>`, closed with its last handle; the registry by
path remains, with weak entries, so logs that name the same path share
one descriptor and one mutex. The GeoIP database (`GeoDb`) belongs to the
rule set, because the C API creates rule sets without a `ModSecurity`.
Process state on purpose: the LMDB environment (LMDB forbids opening one
twice in a process), the `SharedFile` registry, the server id and the
per-thread PCRE2 match scratch.

**Comments describe the Rust code.** They do not describe or compare
with the C++ code. Names that mean something to users stay: SecLang
directives, actions, operators, variables, `msc_*`.

**Tests that run a transaction are in one place.** A test inside a source
file calls the functions of that file with an input and checks what they
give, as those of `modsecurity-operators` and `modsecurity-transformations`
do. A test of what a rule, a variable or a body does to a transaction takes
the parser, the plan and the evaluation together: it is in
`crates/modsecurity/src/engine_tests`, by subject, written as a
configuration and a request where that can say it. They are in the crate and
not in `tests/` because many look at the state of the transaction, which is
not public.

## SecLang front end

**One crate knows the language.** `modsecurity-seclang` holds the grammar
and every name and value of SecLang: directives, variables, operators,
actions and what each takes. A configuration comes out as typed
statements (`ActionKind`, `VariableName`, `OperatorName`, `Phase`, ...),
and the engine applies them with `match`es the compiler checks for
completeness. The language is closed: adding a word to it changes the
parser. Before, the crate knew only the shape and the engine read the
texts again, in five places (the actions, the properties of a rule, the
ids, the settings, the operators), and an unknown name was found late.
What stays in the engine is what the language cannot judge: the
parameters of the operators, regular expressions, files and scripts.

**A `pest` grammar.** `src/seclang.pest` replaced a port of the flex
scanner and bison parser, which was hard to change and carried scanner
bugs. `pest` was kept after a review: the grammar is short and its quirks are documented next
to the rules that have them. Two C++ scanner quirks are kept because
configurations rely on them: a `%` right after a macro (`%{VAR}%`), and an
action list missing its closing quote at the end of a line.

**The statements hold the file's bytes.** The grammar reads one `char`
per byte (Latin-1), which stays inside the crate: a text of a statement is
the file's bytes, or a `String` where the engine compares or shows it.
Every part has a span in file bytes, and `Source::position` gives
line and column. `statements(&source)` is the one way to read a
configuration.

**Rules are bytes end to end.** `RulesBuilder::load_bytes` is the entry
point (`load` wraps it), and `load_file` takes a
`&Path`. A rule set that is not UTF-8 loads and matches its own bytes,
through the C API and the nginx directives too.

**Setting directives are declared once.** The syntax crate's
`setting::SETTINGS` says how each value is written; the engine's
`parser/settings.rs` says what it does, with typed helpers (`choice`,
`on_off`, `limit`, `mode`, ...) so a list of words cannot drift from the
values it maps to. Tests check that every directive has an effect. The
single-valued settings are a `Settings` struct made by the `settings!`
macro, which generates `merge_unset` from the same list.
`parser::tests::dump_outcomes` (what every real configuration and many
generated lines build) is the check of every parser change.

**A configuration in JSON is a second front end, not a second kind of
rule** (`modsecurity_seclang::json`, `docs/json-configuration.md`). A program that
writes a configuration builds SecLang out of what a person typed, and has
to escape it. Some texts cannot be written in SecLang at all (one that
ends with a backslash, the literal `%{name}`, an argument name with a space
and a quote), and a wrong escape gives a rule that loads and never matches.
In the JSON document a string is the text: nothing in it is a quote, an
escape or a macro, and a macro is a variable of its own in a list.
Everything else mirrors SecLang, so there is one reference for what a name
means: the document is the list of directives, each with its SecLang name
and its parts (a setting its value, a rule its variables, its operator and
its actions, by their SecLang names). It holds every directive, not only
rules: the directives a program writes most (exclusions by tag or message,
updates of targets) take the same typed text. The one part that is not
SecLang's is `chain`, the rule that continues a rule: a chain is one
object, which cannot be left open or cut by reordering a list. The
document is read into the statements SecLang is read into, by the
functions that read SecLang's names and values, so the engine does not
know which of the two it was. A typed field per action or per setting was
turned down: it would be a second table to keep in step with the first. A file is JSON by its name
(`*.json`), which makes `Include`, the C API and the nginx directives load
it with no new directive or function. The check of the front end is
`tests/json.rs` of the crate: every directive of CRS and of the regression
tests, written in JSON from its statement, is read as the same statement.

## Rules: building, the plan and evaluation

**Rules are built once: `RulesBuilder`, then `Rules`.** A builder loads
and merges built `Rules`; `build()` compiles the plan and gives `Rules`,
which never change. Before, the plan was compiled
lazily and reset by every load or merge, so it matched the rules only if
calls came in the right order. The C API's `RulesSet` (a capi type) is a
builder until a transaction or merge needs the rules, and a builder again
when rules are added. Errors still accumulate in the builder, as the C
API reports them; a merge whose settings fail still succeeds and records
the error. Making that an error is a behavior change of its own, not
done.

**The rule plan works out once what a rule set means.** A rule alone
does not say what runs: `SecDefaultAction`, `SecRuleUpdate...` and
`SecRuleRemove...` change it. `rules_set::plan` compiles, per phase, the
steps, and each `Link` holds a rule's effective transformations,
targets, default and added actions, `block` actions, `setvar`s and what
the load-time optimizations decided. Removals by tag or message are
decided there, with the text as written. Evaluation only looks at what a
transaction can change (`ctl:`). The rule's own actions and its operator
stay in the rule.

**What the plan knows of a rule comes from that rule alone.** Until
2026-12-18 an analysis walked the plan when the rules were loaded, with
what was known of `TX` at each rule, and folded away the rules whose
outcome no request changes: the paranoia checks of OWASP CRS and what
they skip. It was removed. It had to be right about every rule and every
way a server runs a transaction (phases left out or repeated, keys a
connector sets, `ctl` removals), it evaluated wrongly twice, and most new
features had to teach it something. The engine is slower for it
on OWASP CRS, by about 16% at paranoia level 1 and 8% at level 4 (the
commit has the numbers), which the owner accepted for the simpler engine.
An optimization that needs to know what other rules did is not to come
back.

**A rule is evaluated in one way.** `eval/sec_rule.rs` is the whole of it:
the values of each target are transformed and given to the operator, and a
match runs the actions and is logged. Two ways around it were removed on
2026-12-23: a rule that tests one `TX` variable was decided from the
variable without being evaluated, and a rule that no log reports did not
describe its match. Together they saved 7 to 10% of the instructions of a
request of OWASP CRS; making the one way cheaper gave that back (a value
is copied only when a transformation changes it, and `TX` keeps a variable
in the spelling its rules ask for). What still leaves work out is the next
two entries, each one check in that loop.

**A plain value is not given to a rule that cannot match one.** A plain
value has only ASCII letters and digits. At load time an operator says
whether it can match one (`Operator::never_matches_plain`): `@rx` from
what PCRE2 says of the compiled expression (the bytes a match starts
with, and a byte it must have), `@pm` from its phrases, `@detectSQLi` and `@detectXSS` from claims tested in
`libinjection`. The plan keeps the answer (`Link::skips_plain`) when the
operator is not negated and every transformation keeps plain values
plain (`keeps_plain`). Anything not decided is evaluated: an expression
PCRE2 says nothing of, macros, a Lua transformation, a detector given by
the unit runner, debug log level 9. A second parser (`regex-syntax`)
decides more expressions (PL1 with 6% fewer instructions), but where it
read an expression otherwise than PCRE2 an attack was not seen, twice.

**Transformations that cannot change a value do not run.**
`Transformation::leaves_unchanged(classes)` answers from the kinds of
bytes in a value, which a `VariableValue` remembers (`byte_summary`).
A wrong answer would hide a decoding step from a rule, so the test of
`classes.rs` and the `transformations` fuzz target check every claim on
generated values. Transformations that change nearly every value
(`length`, `md5`, the base64 ones, ...) always run.

**The phases are the six a rule can name.** `Phase` is the parser's
(`modsecurity_seclang::values::Phase`), and the engine uses it as it is:
the order of its variants is the order the phases happen in, its number
is the one rules write (`phase:2`) and its position in a table of one
entry per phase. The engine had a second enum with a seventh phase, the
one of the URI as libmodsecurity has it, which no rule can be in and
which is never run, and a function from one enum to the other.

**Rule evaluation lives in `crate::eval`.** `eval/phase.rs` walks a phase
(skips, markers, `allow`, removed rules), `eval/rule.rs` runs one rule
(`RuleRun`), `eval/sec_rule.rs` the `SecRule` kind, `eval/actions.rs` the
actions. `rule/` and `rules_set/` hold what the configuration says and
the questions asked of it at load time.

**A rule and an entry are different things.** `Rule` is a `SecRule`,
`SecAction` or `SecRuleScript` (`RuleKind`); a marker is a position in
the list, so a rule set lists `Entry::Rule(Arc<Rule>)` or
`Entry::Marker(name)`. A rule's fields are private. A rule with `chain` and no
next rule stays representable: it is the parser's state between the two
rules.

**Properties, transformations and actions are separate.** `id`, `phase`,
`rev` and the other properties never run, so they are fields of
`RuleActions`, which `Rule::new` takes. Transformations are a list of their own,
including in `SecDefaultAction` (`PhaseDefaults`) and
`SecRuleUpdateActionById`. `capture` and `multiMatch` stay actions: the
two directives accept them, and making them properties would refuse
configurations that load today.

**Actions are one enum and one function.** `RuleAction` has a variant
per action with its value, and `RuleAction::run` is what each does to the
transaction and to the rule's message; the three with more to them
(`setvar`, `expirevar`, the `sanitize*` ones) have a module. An action is
not a type of its own behind a trait, and it does not reach the
transaction through a context of typed operations: that was the shape for
moving the actions to a crate, which was decided against (`PLAN.md`), and
it cost a file per action for what is a line or two. `rule::Actions`
keeps a rule's run-time actions in the order they run.

**A rule id is a `u64`, and it may be absent.** `rule::Id` is `u64`;
`rule::id::parse` and `parse_list` are the one way ids are read. Chained
rules and `SecAction`s may have no id, so id and severity are `Option`s
and 0 is a real value; logs print `Rule::logged_id()` (0 for none).

**A string with macros is read two ways.**
`RunTimeString::expand_in_rule(t, rule)` or `text()` as written, each a
`Cow` that borrows when there are no macros. A string is always
expanded for a rule (the macros of `RULE` give its properties), so no
caller says whether there is one; a test that has none uses an empty
rule. The string is the list of its pieces, texts and variables: one
without a macro is no piece or one text.

**Score removal is decided at load time.** A `setvar` knows when built
whether it sets a score (`SetVar::sets_a_score`), and the `Link` says
whether its rule's score is removed (`Link::score_removed`), so a match
costs a flag check. The actions a match runs are the lists of the
link's `MatchActions`, ordered when the plan is built.

## Variables and collections

**The variables a transaction holds are a crate; the targets that read
them are the engine's.** `modsecurity-variables` has
`TransactionVariables`, `SingleVariable`, `MultiVariable` and the recorded
matches: what reading a request fills. It does not see the transaction
(the debug log line of an excluded key goes to a `DebugSink`). A target
(`Variable`, `src/variables/variable.rs`) stays in the engine, because
most of its other sources are the engine itself: `RULE` reads the chain
being evaluated, `XML:/xpath` the namespaces of the rule, `DURATION` and
`CHALLENGE_TOKEN` the transaction, a persistent collection its storage
and what to do when it fails. A context trait for them would be as wide
as the transaction, for no caller but one.

**Transaction variables are declared once.** `table.rs` of the
`modsecurity-variables` crate has one line per variable, and a macro makes `TransactionVariables`, its
constructor and the lookup rows (`SINGLE`, `MULTI`). SecLang-only aliases
are rows without a field. `MATCHED_VAR` and its family are built when
read from the recorded matches (`matches::Matches`).

**One selector, one name.** The keys of a variable are one
`Selector { All, Key, Regex }`; a `Variable` keeps its full name and the
length of its collection part. `setvar` holds its target collection and
key macro (`set_var::Collection`), not a `Variable`.

**`Transaction` state is grouped by purpose.** `http` (`HttpData`),
`body` (`BodyProcessing`), `ctl` (`CtlOverrides`, with the questions
`removes_rule_id`, `removes_rule_by_tag`, `removes_target`), `eval`
(`EvalState`) and `outcome` (`Outcome`). The connector-facing methods
are split by direction (`transaction/request.rs`, `response.rs`).

**Containers without libstdc++ semantics.** `TxVariables` is a
`BTreeMap` by lowercased name and `MultiVariable` (`ARGS`, headers, ...) a
vector in request order. The in-memory persistent collections are a
`BTreeMap` with exact keys (case is `compartment_key`'s rule), swept when
an insert doubles what the last sweep left.

**`TX` and a persistent collection are read alike and owned
differently.** `TxVariables` and `CollectionBinding` have the same `get`,
`resolve` and `resolve_names`. They stay two types: `TX` belongs to one
transaction, takes no lock, cannot fail and lends its values, while a
persistent collection is a shared storage that may fail and gives copies.
The storage (`Collection`) knows keys and values only; names, regular
expressions, exclusions and the variables a rule sees are the binding's.

**A `VariableValue` is a plain `Arc` of a struct.** Copies share it and
the rare changes go through `Arc::make_mut`. The bytes are a `Vec` of
their own: a value in one allocation (`triomphe::ThinArc`) saved about
2.6% of the instructions at CRS PL1 with glibc's malloc and nothing with
mimalloc, which the nginx module uses, for much more code.

**One `Collection` over LMDB or redb.** A `Store` trait has what differs
(`get`, `replace`, `delete`, `walk`, `delete_among`), and `Stored<S>`
implements `Collection` once. redb (multi-writer mode) is opt-in; LMDB
stays the default until the two are compared in production-like use.
With both features on, redb is used.

**Stored collections are swept a part at a time, and LMDB keeps a
reserve.** Every `Sweeps::EVERY` writes of a process look at the next
`Sweeps::LOOKED_AT` records and delete the expired ones. A sweep of the
whole file in one transaction held the write lock for seconds on a large
file and failed when the map was full. A full LMDB map cannot delete
either, so `Txn::leaves_room` refuses a write that would leave less than
a 64th of the map free.

**A collection timeout is part of the record.** `SecCollectionTimeout`
is stored with each record, beside `expirevar`'s expiry, so readers and
sweeps only ask `is_expired`. The storage is shared by rule sets and the
timeout belongs to one, so `Collection::set`, `update` and `set_expiry`
take it, and a `CollectionBinding` holds its rule set's.

## Operators and transformations

**Operators are a crate behind a `Context` trait.** `modsecurity-operators`
holds the operators that only match. The engine's `MatchContext`
implements `Context` (parameter expansion, captures, offsets, the debug
log), and a constructor gets `Resources` for the files and URLs a
parameter names. Construction is fallible, so no operator exists half
built. `build` makes the operator of an `OperatorName`, which the SecLang
crate reads (with the operator's names and what its parameter is). The
modules are private; the engine uses `build` and the traits.

**Engine operators stay out of the hot loop.** `@inspectFile` and
`@verifyChallenge` need the transaction and are built by the engine.
`Operator::evaluate` sends them to `evaluate_in_engine`, which is
`#[inline(never)]`: inlined, every CRS request ran about 0.6% more
instructions. A new engine operator should keep that shape.

**A `Regex` is a compiled pattern.** `Regex::compile` is the only way to
make one, so searches have no invalid case. It keeps PCRE2's minimum
match length and answers "no match" for a shorter subject without
calling PCRE2.

**libxml2 schemas and DTDs are parsed once, behind a mutex.** libxml2
promises no concurrent use, and DTD validation writes into the DTD. With
external entities off the file is loaded again at each evaluation.

**The transformations crate stands on its own.** `Transformation::ALL`,
`name()` and `uses_context()` say what the engine needs to know; the
upstream vectors run on the crate (`tests/upstream.rs`). Each
transformation has its module. `apply` writes into `Buffers` the caller
keeps, so buffers keep their capacity across values.

**A transformation can be a Lua script** (`t:lua:...`,
`docs/lua-transformation.md`). `actions::Transformation` is a name and a
private `Kind` (`BuiltIn` or `Lua`); for a script every load-time answer
is the careful one. Its state is per thread because mlua's state is not
`Sync`. A declared form (`SecTransformation`) was tried and dropped: on
the CRS command-injection rules it was slower than the regex it replaced
and lost 7 CRS tests.

**Byte encodings are `modsecurity-codec`.** Hex digits (as `Option`s),
URL and base64 decoding, the shared in-place decoder loop and byte
search, used by the engine, body processors and transformations. Decoders
search for their marks (`find::first_of`, `memchr`) instead of testing
every byte. Nothing in the codec reads a value as a C string.

**A NUL byte is a byte.** `chars::c_str` cuts at a NUL only where a value
goes to C or a test of the original suite expects it (`t:base64Decode`).
Only `t:hexDecode` keeps unchecked hex arithmetic, because the unit
suite expects it.

**libinjection's API is its detectors.** `detect_sqli` and `detect_xss`
return a `Detection` (`Clean`, `Attack`, `ParserError`); tokenizers are
private. Operators hold their detector (`with_detector`), so the unit
suite's forced errors need no test hook in the detection path.

## Body processors

**Body processors are functions over the whole body.**
`modsecurity-body`'s `multipart::parse`, `json::parse` and `Xml::parse`
take the body and their settings as arguments, and report through a
context trait (JSON through a closure). There is no streaming parser,
on purpose: the engine keeps the whole body and the phase 2 rules run
after it, and refusing a body during the parse is the owner's decision.

**The JSON reader is our own, and lenient.** The rules do not see what
follows an error in a body, so the reader refuses no more than yajl did.
`jiter` was turned down although it is several times faster (0.3 against
1 µs for a 210 byte call of an API, 2 against 38 µs for a text of 63 KB,
beside the rules a small part of a request): it refuses half of a
surrogate pair (`"\ud83d"`, valid JSON that Python reads), invalid
UTF-8, vertical tabs and form feeds between tokens, and numbers of more
than 4300 digits.

**A multipart part's content is a range of the body.** Values and their
origins are ranges of the body, an upload is written with one call, and
a `TmpFile` has one owner: the parser makes it, the transaction deletes it
unless kept. `tests/data/multipart.trace` is the golden trace of
everything the parser reports.

**Arguments from a body have an allowance.** `ArgumentBudget` bounds
the total size of the names and values of the arguments a JSON or XML
body may produce: 8 bytes per body byte, and 64 KiB for a small body, as
libmodsecurity 3.0.19. Going past it is a processor error.

**Engine-side choices are made once.** `transaction::BodyProcessor`
(`UrlEncoded`, `Multipart`, `Json`, `Xml`) is the processor and writes
`REQBODY_PROCESSOR`. `Transaction::response_type_is_listed` decides once what
`SecResponseBodyMimeType` says of a response, for both appending and
inspecting.

## Logs

**One debug log interface.** `DebugSink` and `ms_dbg!` (in
`modsecurity-types`) are used everywhere; the message is formatted only
when the level is logged. The public `DebugLog` trait is one method,
`write`; the level and file are settings of the rule set
(`debug_log::Logger`).

**A rule message is data; the logs render it.** `RuleMessage` has
accessors, so an embedder does not parse text; `rule/message/text.rs`
and `json.rs` render it. nginx takes messages (`ServerLogFormat::RuleMessage`)
and formats one only when the request's error log keeps `info`.

**A set of flags is a `bitflags` type** (`audit_log::Parts`, with the C++
bit values); a choice of one is an enum.

**Sanitizing changes the logs, not the transaction.** The sanitize
actions record marks (`transaction::sanitize::Sanitize`); rules keep
seeing every value, and the logs ask `Transaction::logged_*` for what
to write.

**Audit log encryption works on parts** (`docs/audit-log-encryption.md`).
A part is in clear, encrypted or absent. The entry is sealed whole, so a
decrypted entry is the clear entry byte for byte. Part H stays with the
request data masked, because messages are what makes the log useful
without the key. It fails closed: a part to encrypt is never written in
clear. A check across directives at load time is not possible, because
nginx loads a location's rules before it merges them.

**An intervention's log has a gap for the status.** The pending
intervention (`PendingIntervention`) keeps a rule message's line in two
parts around the status code, so text from the request is never searched
or replaced. The public `Intervention` is always disruptive.

## C API and Rust API

**A small public Rust API.** The API is the types re-exported at the
crate root, plus `inspection` and `middleware`; everything else is
`pub(crate)`. `modsecurity::internal` is `#[doc(hidden)]` and only for
the repository's test tools.

**A staged API on top of `Transaction`.** `inspection` puts the phase
order in types (`Inspection` → `RequestHead` → ... → `ResponseBody`); a
step gives `Result<next, Blocked>`, and logging runs when the last value
is dropped. `Transaction` keeps the shape of the C API, which the C API
and the nginx connector use.

**Embedding features are opt-in.** `http` adds `http::Request` and
`Response` methods and `Intervention::to_response`; `tower` adds
`middleware::ModSecurityLayer`, which streams bodies frame by frame up to
the limit and passes them on as `InspectedBody`.

**An optional feature is a pair of modules.** The module that needs a
library has a `disabled.rs` beside it with the same API: a type that
cannot exist (`enum Lua {}`) or does nothing, and constructors that fail.
`mod.rs` chooses between them, and nobody else asks whether the feature
is on. `UNAVAILABLE` there is what a directive that needs it answers.

**Panics stop at the C boundary.** Every `msc_*` function and every
function nginx calls runs under `catch_panic`. After a panic a
`CTransaction` does nothing and reports a disruptive 500 (fail closed).

**C API strings come from `malloc`.** Callers may release them with
`free`, as with the C++ library; Rust's allocator is not always `malloc`
(a static library in a program with its own global allocator).

**The ABI is a test.** `crates/modsecurity-capi/tests/abi.rs` compares
the exported `msc_*` symbols with `tests/symbols.txt` and the SONAME
with `libmodsecurity.so.3`.

## nginx connector

**Handlers are safe code over `nginx.rs`.** Every access to an nginx
structure is a method of `connectors/nginx/src/nginx.rs` with its
`SAFETY` comment. Calls that can free the request pool (`finalize`,
`run_phases`, `read_body`, ...) are `unsafe fn`, and each call says why
it holds. State is types: `RequestBody` and `Response` for how far the
transaction is with each, and `Intervention` for what
`process_intervention` answers.

**The context is borrowed from the request.** nginx calls a handler of
the module from inside another one: a variable of the module in a string
of the configuration or in an `add_header`, the head of an error page
that goes through the filters, the body handler when the body is already
read. Each takes the context, so a handler that still held a reference
to it had two (2026-12-18: in four places, with SAFETY comments that
said otherwise). Now the calls that can come back take the request
`&mut`, and `Ctx::of(&mut request)` is the only way to the context: the
compiler refuses such a call while the context is in use. A filter
decides with the context (`Head`, `Outcome`) and acts on nginx after.

**A level without rules of its own shares its parent's.** nginx makes a
configuration for every `server` and `location` and merges each with
its parent. Only a level with a `modsecurity_rules*` directive builds
rules (its own after its parent's); the others hold the same
`Arc<Rules>` as their parent (`LevelRules`). Before 2026-12-18 each
level had a copy with its own plan: 490 MB for CRS and 1,000 locations,
now 24. Two locations have the same rules when they have the same
`Rules`, which is how a request that an internal redirect takes to
other rules is told.

**The module exports its own module tables.** `ngx_modules`,
`ngx_module_names` and `ngx_module_order` are written out, because
`ngx_modules!` gives an empty order list; the filters run after copy,
headers and postpone, and before gzip. The `ngx` crate is not a
dependency.

**`nginx-sys` is vendored with bindgen 0.73.** bindgen 0.72 laid out a
bit field differently from the C compiler: with the request structure
of nginx 1.29.3 (a port before its flags), 57 flags of the request were
misplaced, and on nginx 1.30 the connector read and wrote the wrong bits. `connectors/nginx/nginx-sys/PATCHED.md`
says when to remove the copy.

**Client fingerprints are a module of their own.** `client-fingerprint`
parses ClientHello and HTTP/2 frames without `unsafe` or nginx;
`nginx-fingerprint` gets the bytes without patches to nginx or OpenSSL.
It is separate from the ModSecurity module because users of fingerprints
need no rule engine, and the two change for different reasons. Code both
modules need is `nginx-common`.

**The module allocates with mimalloc.** Requests cost the engine about
a hundred small allocations, which overflow glibc's per-size caches; with
mimalloc the module's share of a request without rules is about a
quarter smaller. It is built for dlopen (`local_dynamic_tls`) and without
huge pages (`no_thp`), which made every process tens of MB larger. The C
library (`modsecurity-capi`) keeps the process's malloc: it lives in the
embedder's process, whose allocator is the embedder's choice.

## Features beyond C++

**OpenAPI validation: the engine validates, the rules decide.**
`modsecurity-openapi` depends on no workspace crate. With `SecOpenApiSpec`
the document is compiled at load and shared (`Settings::openapi_spec`);
results are `OPENAPI_*` variables filled before phases 1 and 2.
`serde_yaml` is unmaintained and is to be replaced.

**The JavaScript challenge is stateless** (`docs/challenge.md`). `issue`
and `verify` take the key, the time and the client as arguments, so tests
use a fixed time.

**A challenge provider is asked once, then the pass is ours.** The nginx
module asks the provider's `siteverify` in nginx's thread pool, since the
engine is synchronous. Then it sets a pass (`2.<time>.<mac>`) that
`@verifyChallenge` checks like a solved token, so requests never wait for
the provider. Only a token the server gave this client starts a call. When
the provider cannot be asked, the module refuses or lets the visitor in,
and does not fall back to the proof of work.

**The challenge is an action.** `challenge` is a disruptive action like
`deny`: what to do with a client is the choice of the rule that matched,
so a rule can challenge only what it matches (a page, a band of anomaly
scores). The action holds the whole decision (the cookie, a page load or
not, the page's token), which a rule set could only spread over several
rules, and checks the cookie once per transaction. With a solved
challenge its rule is not logged, also in `DetectionOnly`. A rule asks
for a level, `pow` or `interactive`, and a pass of a level does for the
ones below it; without one, the connector's offer decides, so that a
provider is never skipped by doing the proof of work.

## Dependencies

**Crates replace ports of C and C++ code** where their semantics were
confirmed on generated inputs: `aho-corasick` for `@pm`, prefix tries
(`IpSet`, `prefix-trie`, `ipnet`) for `@ipMatch`, `memchr` for substring
search, `tempfile` for upload files. `wordexp` stays hand-declared: the
`libc` crate lacks it.

**The HTTPS client is `ureq` with rustls.** It checks certificates
against the platform's trust store (`rustls-platform-verifier`), because
a bundled list would not know an organisation's own CA. Every request has
a time limit.

**ssdeep is written in Rust** from the published algorithm, not from
ssdeep's sources. `ffuzzy` was turned down for its GPL licence, which
would make the library and the nginx module GPL. Tests compare with
libfuzzy only with the `compare-libfuzzy` feature.

## Changes to the Rust API

Newest first. Only names of the `modsecurity` crate's public API.

- 2026-12-23: `RulesBuilder::load_from_uri` and `load_with_ref` are
  gone: they were `load_file(Path::new(uri))` and
  `load_bytes(text.as_bytes(), reference)`, which remain.
- 2026-12-23: `challenge::provider::request_body` and the free
  `echoed_data` are no longer public: a connector uses `Verifier` and
  `Answer::echoed_data`.

- 2026-12-22: `Transaction::set_server_name`: a server that knows which
  host it serves the request for says so (`SERVER_NAME`), when that is
  not the `Host` header.
- 2026-12-22: `RulesBuilder::load_json`: a configuration written in JSON
  (`docs/json-configuration.md`), from memory. `load_file` reads a file
  named `*.json` as one.

- 2026-12-21: `challenge::Level` and
  `Transaction::offer_interactive_challenge`: the level of a challenge,
  and a connector with a challenge provider says so.

- 2026-12-21: `challenge::provider::Provider::is_test_secret`: whether a
  secret is one a provider publishes for tests, whose verdicts are for a
  site of the provider's and without the page's data.
- 2026-12-21: `challenge::provider` (`Provider`, `Answer`, `Verdict`,
  `Verifier`, `request_body`, `echoed_data`) and
  `Transaction::verify_challenge_token`, `issue_challenge_pass` and
  `challenge_lifetime`: a connector checks a challenge provider's answer
  and gives the client a pass that `@verifyChallenge` accepts.

- 2026-12-18: `Transaction::response_body_is_inspected` is false with the
  rule engine off (no rule gets the body), and
  `Transaction::response_body_limit_reached` is public.
- 2026-12-18: `RulesBuilder::declare_tx_vars` is gone: nothing needs to
  know which `TX` keys a connector sets (`Transaction::set_tx_var`).
- 2026-12-15: `RulesSet` is gone. `RulesBuilder` loads, merges built
  `Rules` (`merge(&Rules)`) and takes `declare_tx_vars` and
  `with_debug_log`; `build()` gives the `Rules` that transactions,
  `inspection` and the tower layer take; `Rules::into_builder` goes back.
  `RulesSet::prepare` is gone.
- 2026-12-15: the cargo feature `curl` is gone; use `https-client`.
- 2026-12-17: a `DebugLog` need not be `Any` (it was a supertrait).
- 2026-12-17: `ModSecurity::set_server_log_cb(format, callback)` says what
  the callback receives, a `ServerLogFormat` (`Text` or `RuleMessage`);
  `set_server_log_cb_with_properties` and `LogProperties` are gone.
- 2026-12-07: `DebugLog` has one method, `write(level, id, uri, msg)`;
  `level`, `set_level`, `file`, `set_file`, the `write` without a
  transaction and `DefaultDebugLog` are gone.
- 2026-12-07: `RuleMessage::log` takes no `LogParts` (no longer
  exported): `log(t, code)` and `error_log(t)`.
- 2026-11-21: `RuleMessage::rule_id()` returns `Option<u64>` and
  `severity()` `Option<u8>` (0 is a real id and severity).
- 2026-11-21: `Intervention` has no `disruptive` field and no `Default`:
  what `Transaction::intervention` gives is always disruptive.
- 2026-11-21: the tower inner service takes
  `Request<InspectedBody<ReqBody>>`, and `ResponseBody<B>` is
  `Either<Full<Bytes>, InspectedBody<B>>`.
- 2026-11-20: `RuleMessage::rule_id()` returns a `u64` (was `i64`).
- 2026-11-16: `ModSecurity::set_server_log_cb_with_properties` takes
  `LogProperties` instead of the `i32` `*_LOG_PROPERTY` constants.
- 2026-11-14: loading and merging return `LoadError` instead of
  `Result<usize, String>`.
- 2026-11-14: the modules are private; the API is the root re-exports
  (`ModSecurity`, `Transaction`, `Intervention`, `RuleMessage`,
  `DebugLog`, the log callback types, the version constants, ...), and
  the debug macros are not exported.
