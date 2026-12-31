# Design decisions

The decisions that still shape the code, one short entry each: what was
chosen, why, and what was turned down when that matters to someone
tempted to change it. The full reasoning, the measurements and how each
change was checked are in the commit messages (`git log --grep`,
`git log -S`). The design log this file replaces is
`git show b4a5c91:REFACTORING.md`.

An entry is here when it records a choice someone could undo without
knowing why it was made: what was turned down, a measurement, or a "not
again". What the code is and where it is belongs in `ARCHITECTURE.md`;
the intentional behavior changes in `MIGRATION.md`; the changes to the
public Rust API in `CHANGELOG.md`.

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

**A stage's crate does not know the other stages; the engine binds them.**
The crates of the stages (the language, the body processors, the
variables, the collections, the operators, the transformations) depend
only on the crates of common utilities (`native`, `codec`, `log`; the
operators on `libinjection` too). What connects two stages (which
variable a SecLang name is, which operator, which setting a body
processor gets) is the engine's, which depends on all of them.

The crates are for other programs too, so they do not have SecLang's
words, not even as strings: `modsecurity-variables` lists no variable,
`modsecurity-collections` no collection, and an operator or a
transformation is a type or a variant, not a name. Names are in the
language's enums (`VariableName`, `OperatorName`, `TransformationName`),
and the engine binds each with a `match`, so that one that is missing does
not compile. Tables of names in the crates, looked up by string, were
turned down: every name was written twice, and only a test compared them.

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

**A file with only tests is in a `tests` directory** (or is the
`tests.rs` of a module), so that the other files of a folder are the
code. The engine's are in `engine_tests`.

**Tests that run a transaction are in one place.** A test inside a source
file calls the functions of that file with an input and checks what they
give, as those of `modsecurity-operators` and `modsecurity-transformations`
do. A test of what a rule, a variable or a body does to a transaction takes
the parser, the plan and the evaluation together: it is in
`crates/modsecurity/engine_tests`, by subject, written as a
configuration and a request where that can say it. They are in the crate and
not in `tests/` because many look at the state of the transaction, which is
not public.

**WebAssembly is one target, `wasm32-wasip1`, and what is not Unix is in one
place.** `crates/modsecurity/src/utils/os` has the calls `std` does not have
for every system, once for Unix and once for the others, with the same
functions. Outside it only the lock of a log file (`modsecurity-log`), the
mode of an uploaded file, `@rbl` (not there
without DNS) and `wordexp` ask which system it is. WASI has
the clock and the random numbers that `wasm32-unknown-unknown` has not, a
proxy that loads plugins has them, and a browser can be given them with a
few lines of JavaScript: one build serves both. Measured with CRS at
paranoia level 1 in wasmtime 52: a 4 MB module, about 300 us for a request
against 200 us for the same engine as native code and 155 us with PCRE2.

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
`loader/settings.rs` says what it does, in a `match` over the `Setting`
enum that the same list makes: the compiler checks that every directive
has an effect. The
single-valued settings are a `Settings` struct made by the `settings!`
macro, which generates `merge_unset` from the same list.
`loader::tests::dump_outcomes` (what every real configuration and many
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
it with no new directive or function. The JSON Schema of the document, for
editors and programs (`docs/json-configuration.schema.json`), is made of the
tables of names by a test (`tests/json_schema.rs`), which fails when the file
is not up to date. The engine does not use it: its own errors are better.
The check of the front end is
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

**A chain is a list.** Until 2026-12-25 a rule owned the one chained to
it, as in C++, and nothing led back. The plan had a list beside it, walked
in step; the evaluation called itself for the next rule and kept the
rules before it in the transaction, for `RULE`; and each rule asked
whether it was the first one before it was logged. A `Chain` is now the
entry of a phase, a rule alone is a chain of one, and its plan has the
rules: evaluating it is a loop over them, then one over their actions
backwards.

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
bytes in a value, which a `VariableValue` remembers (`classes`).
A wrong answer would hide a decoding step from a rule, so the test of
`unchanged.rs` and the `transformations` fuzz target check every claim on
generated values. Transformations that change nearly every value
(`length`, `md5`, the base64 ones, ...) always run.

**Properties, transformations and actions are separate.** `id`, `phase`,
`rev` and the other properties never run, so they are fields of
`WrittenActions`, which `Rule::new` takes. Transformations are a list of their own,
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

## Variables and collections

**What a variable is made of is a crate; which variables there are is the
engine's.** `modsecurity-variables` has one value, values under keys and
variables set by name, and could serve another rule engine: it lists no
variable of ModSecurity. The engine's table (`src/variables/table.rs`)
pairs each field of `TransactionVariables` with its `VariableName`, so a
name is written once, in the language, and the compiler finds a name used
twice. A target (`Variable`, `src/variables/variable.rs`) is the engine's
too, because most of its other sources are the engine itself: `RULE` reads the chain
being evaluated, `XML:/xpath` the namespaces of the rule, `DURATION` and
`CHALLENGE_TOKEN` the transaction, a persistent collection its storage
and what to do when it fails. A context trait for them would be as wide
as the transaction, for no caller but one.

**Containers without libstdc++ semantics.** `NamedVariables` (`TX`) is a
`BTreeMap` by lowercased name and `MultiVariable` (`ARGS`, headers, ...) a
vector in request order. The in-memory persistent collections are a
`BTreeMap` with exact keys (case is `Record`'s rule), swept when
an insert doubles what the last sweep left.

**`TX` is a variable; a persistent collection is a storage.** Rules read
both alike, but `TX` belongs to one transaction, takes no lock, cannot
fail and lends its values, so it is a kind of variable
(`NamedVariables` of `modsecurity-variables`) and holds its values ready
to be matched. A persistent collection is shared, may fail and gives copies:
`modsecurity-collections` knows keys and values only, and what a rule
selects of a record and how it sees it is the engine's
(`src/variables/persistent.rs`).

**No crate for shared types.** `modsecurity-types` had whatever two
crates both named (the values of variables, settings of the parser, the
debug log), so it tied together crates that had nothing else in common.
A type belongs to the crate of its stage; when two stages name the same
thing, each has its own and the engine converts.

**No crate for "utils" either: a helper is in the crate of what it does.**
The debug log and the shared log files are `modsecurity-log`, the JSON
writer is `modsecurity-codec`. What only the engine needs (finding rule
files, local time, the server id, running a program) stays in its
`src/utils`. The files of `modsecurity-log` are behind a feature, `file`:
a crate that only writes messages (`modsecurity-operators`,
`modsecurity-body`) depends on a trait and a macro, and brings nothing
else to a program that uses it alone. A build of the workspace turns the
feature on for all, so CI also tests the crate without it.

**An exclusion is applied in one place.** `!ARGS:id` is honoured by
`Target::evaluate`, on the values the variable gave, whether the rule, a
`SecRuleUpdateTarget...` or both wrote it; the plan puts the exclusions of
a target's collection next to it. Before, a rule's own were filters inside
each container (`ARGS`, `TX`, `IP`, `ENV`) and an update's another filter
in the evaluation, and the two did not cover the same targets. What a
transaction removes (`ctl:ruleRemoveTargetBy...`) is still apart: it is
known only while the rule runs.

**A `VariableValue` is a plain `Arc` of a struct.** Copies share it and
the rare changes go through `Arc::make_mut`. The bytes are a `Vec` of
their own: a value in one allocation (`triomphe::ThinArc`) saved about
2.6% of the instructions at CRS PL1 with glibc's malloc and nothing with
mimalloc, which the nginx module uses, for much more code.

**One `Storage` over LMDB or redb.** The trait `SortedFile` has what
differs (`get`, `replace`, `delete`, `walk`, `delete_among`), and
`FileStorage` implements `Storage` once. redb (multi-writer mode) is opt-in; LMDB
stays the default outside nginx until the two are compared in production-like use.
With both features on, redb is used.

**In nginx the collections are a table in shared memory, of our own.** The
values are counters and flags that expire, and may be lost when a process
dies; no library makes use of that. The zone is in 16 parts with a lock
each, and the part a dead process had locked is emptied, so no write needs
to be safe to abandon. (1,540 writers killed at random moments, 66 of them
in a change: the lists of every part were whole each time.) The memory
is a slice of atomics, which keeps the code safe Rust. Updates of 100,000
counters (2026-12-31, 7 cores), a second in all, one process and four: the
table 1,240,000 and 3,900,000; LMDB 147,000 and 83,000; redb 14,000 with
either, on a backend without the flush, in a file or in shared memory
(there the commit is the cost, 50 microseconds, and not the system calls).
Turned down: a list per record across the parts, so that one record could
have the whole zone (a walk would need every lock); a wait that sleeps
(with one counter for all processes some waited 0.2 s, and 0.01 s with
`yield_now`).

**LMDB stays, and its file is not trusted.** LMDB reads its file through a
memory map and does not check it (its author has turned consistency checks
down, for the speed of reads), so a file cut short kills each process that
reads it. The process that opens the file reads it to its end first, and
the `-boot` file beside it vouches for the file only after that; what
nothing vouches for is replaced (`open_good`, `MIGRATION.md`). It is one
mechanism for a crash of the system, a cut, and an error found later.
Turned down (2026-12-30): a check of the file's length (a good file may end
before its last page); libmdbx (a fork with the same memory map); redb by
default (next paragraph); SQLite in WAL mode without the wait, which crashed
on none of 100 damaged files (85 gave an error), but whose writers wait by
sleeping: with four processes that write (100,000 updates a second in all,
as LMDB) the longest wait was 2.2 s, and 0.06 s with LMDB. A worker of nginx
serves nobody while it waits.

**redb is the better file and the slower one.** It checks its pages: with
`set_check_integrity_on_open`, none of 600 files damaged at random crashed
or panicked it (without, 259 of the 600 panicked). It refuses
`Durability::None` for a file that several processes write, so each commit
waits for the disk (144 requests a second). A `StorageBackend` of our own
whose `sync_data` does nothing takes that wait away, and was tried
(2026-12-30, not built): 14,000 updates a second, with one process or four,
against 169,000 and 101,000 for LMDB; the longest wait 0.2 to 0.4 s with
four; 60 writers killed one after the other left the file intact. It would
need the `-boot` file as LMDB does. That is what to build if redb should
become more than an option.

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
timeout belongs to one, so `Storage::set`, `update` and `set_expiry`
take it, and a `Record` holds its rule set's.

## Operators and transformations

**Operators are a crate behind a `Context` trait.** `modsecurity-operators`
holds the operators that only match. The engine's `MatchContext`
implements `Context` (parameter expansion, captures, offsets, the debug
log), and a constructor gets `Resources` for the files and URLs a
parameter names. Construction is fallible, so no operator exists half
built. `build` makes an operator from its name; the SecLang crate knows
the names rules may write and what the parameter is (`OperatorName`). The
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

**A search is stopped between windows of offsets, and the time is one for
the request.** PCRE2 has no limit of time and counts its match limit anew at
each offset a match may start at, so an expression that reads to the end of
the value from each of them takes the square of the length:
with CRS 4.32.0 at paranoia level 4, 128 KB of line ends in a JSON string
took more than 20 s. With `SecPcreTimeLimit` a search asks PCRE2 for a match
that starts in the next window of offsets (`PCRE2_USE_OFFSET_LIMIT`; it may
end anywhere), and looks at the clock after each. Turned down: PCRE2's
callouts, a function it calls while it matches. On ordinary text a callout at
every step took 2.5 to 19 times as long, one at each offset up to 12 times;
windows take 4 to 13% longer from 200 bytes on. A value of up to 64 bytes is
not timed, as most searches of a request are of such values: with two readings
of the clock around each, a request took 10 to 13% longer, and it takes 2 to
6% longer without. An expression that takes many steps on so few bytes is
searched again, with the clock: some of CRS 4.8.0 take 5 ms on 64 bytes. A
coarse clock did not help, as any reading holds the processor up. Turned
down too: a limit for each search, as a request can have hundreds of slow
ones; and only setting a variable when the time is up, as a request could
then use it up to hide what comes after. The engine denies it itself.

**libxml2 schemas and DTDs are parsed once, behind a mutex.** libxml2
promises no concurrent use, and DTD validation writes into the DTD. With
external entities off the file is loaded again at each evaluation.

**A transformation can be a Lua script** (`t:lua:...`,
`docs/lua-transformation.md`). `actions::Transformation` is a name and a
private `Kind` (`BuiltIn` or `Lua`); for a script every load-time answer
is the careful one. Its state is per thread because mlua's state is not
`Sync`. A declared form (`SecTransformation`) was tried and dropped: on
the CRS command-injection rules it was slower than the regex it replaced
and lost 7 CRS tests.

**A NUL byte is a byte.** `split::up_to_nul` cuts at a NUL only where a value
goes to C or a test of the original suite expects it;
nothing in `modsecurity-codec` reads a value as a C string.
Only `t:hexDecode` keeps unchecked hex arithmetic, because the unit
suite expects it.

**libinjection's API is its detectors.** `detect_sqli` and `detect_xss` give
a finding, or none; tokenizers are private. The operators turn that into a
`Detection` (`Clean`, `Attack`, `ParserError`) and hold their detector
(`with_detector`), so the unit suite's forced errors need no test hook in
the detection path.

**PCRE2 is a feature, and fancy-regex is what is there without it.** Rules
are written for PCRE2, so it is the default and what the nginx module and
the C library have. The other engine is for builds without C (WebAssembly).
It is not made to act as PCRE2: `translate` (`modsecurity-native`,
`regex/rust.rs`) writes anew only what OWASP CRS and the test suites need,
and `docs/building.md` lists what differs for those who choose it. An
expression it cannot compile refuses the configuration, as with PCRE2; a
rule is never skipped. Measured on the 273 `@rx` expressions of CRS and
14,290 values: the same matches and groups, except `^` after a last line
break (multi-line mode). Turned down: the crate `regex` alone (it refuses
10 of the 273, and has no lookaround), and a translation of all of PCRE2's
syntax (rare spellings, and never complete).

## Body processors

**Body processors are functions over the whole body.**
`modsecurity-body`'s `multipart::parse`, `json::parse` and `Xml::parse`
take the body and their settings as arguments, and report through a
context trait (JSON through a closure). The traits speak of what is in a
body (a field, a file, a text of a part header) and what is unusual about
it is data (`multipart::Anomalies`): which variables that makes is the
engine's mapping (`src/transaction/body.rs`). There is no streaming parser,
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

**Arguments from a body have an allowance.** `ArgumentBudget` bounds
the total size of the names and values of the arguments a JSON or XML
body may produce: 8 bytes per body byte, and 64 KiB for a small body, as
libmodsecurity 3.0.19. Going past it is a processor error.

## Logs

**A rule message is data; the logs render it.** `RuleMessage` has
accessors, so an embedder does not parse text; `rule_message/text.rs`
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

**An optional feature is decided in one place.** A module whose API
the rest of the engine uses with or without the library has a
`disabled.rs` beside it with the same API: a type that cannot exist
(`enum Lua {}`) or does nothing, and constructors that fail. `mod.rs`
chooses between them, and nobody else asks whether the feature is on.
An operator that cannot be built without its library (`@fuzzyHash`,
`@geoLookup`) is instead one arm of `modsecurity_operators::build` that
fails, with no stand-in type: the operator exists only with the feature.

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

**JSON Web Tokens: the engine verifies, the rules decide.** `SecJwt` is
like `SecOpenApiSpec`: `jwt-verifier` depends on no workspace crate, the
checks run before phase 1, and their results are the variables `JWT` and
`JWT_CLAIMS`. An operator (`@verifyJwt`) was turned down: it gives one bit,
and rules need the reason and the claims. The checks are named, since a
site can have more than one issuer.

- A rule that reads `JWT:name` without a `SecJwt name` sees
  `not_configured`, so `!@streq valid` refuses. An error at load was turned
  down: nginx merges the rules of its levels, and the check may come with
  another level.
- `jwt-verifier` uses `ring`, which is in the tree through rustls, and not
  the crate `jsonwebtoken`, which brings a second implementation of the
  algorithms and chooses it once for the whole process, also for an
  application that embeds the engine. The reasons in full are at the top of
  `crates/jwt-verifier/src/lib.rs`.
- The keys are a file read at load. The engine is synchronous and does
  not fetch them while it serves requests.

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
