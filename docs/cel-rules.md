# Rules written as CEL expressions (`SecCelRule`): research notes

Status: **not implemented, not decided.** These are notes for a possible
feature, written 2026-12-11. The facts about the `cel` crate were read
from its repository, crates.io and its issue tracker on that date; it
moves fast, so check them again before building on them.

## The problem

A SecLang rule is one operator over a list of variables. A condition with
more than one part needs a chain (which can only say AND), a `TX` flag
set by one rule and read by another, or a Lua script:

```
# "a POST to /login from outside the office, without our app's header"
SecRule REQUEST_METHOD "@streq POST" "id:100,phase:1,deny,status:403,chain"
    SecRule REQUEST_FILENAME "@beginsWith /login" "chain"
        SecRule REMOTE_ADDR "!@ipMatch 10.0.0.0/8" "chain"
            SecRule &REQUEST_HEADERS:X-App "@eq 0"
```

An OR between two of these parts cannot be written in one rule at all.

## The idea

A second kind of rule whose condition is one expression in
[CEL](https://github.com/google/cel-spec) (Common Expression Language,
the language of Kubernetes admission policies and Envoy RBAC), evaluated
with the Rust crate [`cel`](https://github.com/cel-rust/cel-rust):

```
SecCelRule "request.method == 'POST' && request.path.startsWith('/login') \
    && !(ip(remote.addr).inCidr('10.0.0.0/8') || has(request.headers['x-app']))" \
    "id:100,phase:1,deny,status:403,msg:'login from outside'"
```

The second argument is the action list of SecLang, unchanged: ids,
phases, `deny`, `setvar`, `tag`, `ctl`, the audit log, `SecRuleRemoveById`
and the anomaly scores of CRS all keep working, because to the rest of
the engine it is a rule like any other (as `SecRuleScript` is). Only the
"does it match" part is new.

## What the `cel` crate is (2026-12-11)

- **Crate:** `cel` 0.16.1 (2026-11-24), MIT, MSRV 1.86. It was called
  `cel-interpreter` until 2025-07. About 7.9 million downloads, 57
  crates depend on it (among them Kuadrant's rate limiter `limitador` and
  `kube-cel`).
- **Maintenance:** very active (about 258 commits in three months), led
  by one main maintainer. A release every two to four weeks, and nearly
  every minor release has breaking API changes.
- **How it runs:** an expression is compiled once (`Env::compile`) into
  a `Program`, plain data that threads share. It is evaluated by walking
  the tree with a `Context`. Variables and functions are found by name,
  as strings, at each evaluation; an intermediate result is a heap
  allocation. Compiling a "plan" ahead is an open issue (#355).
- **Variables on demand:** `Context::set_variable_resolver` takes a
  resolver that is asked for a variable by name when the expression
  reads it, and may return borrowed data (`Cow`-backed strings and
  bytes). The engine would not have to build every variable for every
  rule.
- **What an expression reads is known at load:**
  `Program::references()` lists its variables and functions, and the AST
  is public.
- **Limits:** a parser nesting limit (96, which also counts a flat chain
  of operators: `a || b || ...` with more than 96 terms is refused), a
  cap on the iterations of `all`/`exists`/`map`/`filter`, and an
  interrupt or deadline that is polled in those loops only. There is no
  general cost or step limit (#478).
- **No type checker** (#350): `request.method == 5` or a misspelled
  field is an error when the rule runs, not when it loads.

## Where it fits the engine badly

These are the points that decide the design, in the order they matter.

1. **Strings are UTF-8 only.** A CEL `string` cannot hold a byte that is
   not UTF-8, and everything this engine inspects is bytes (CLAUDE.md:
   values are byte strings, `\0` and `\xff` included). The request data
   would have to be CEL `bytes`, and the crate has almost no functions on
   bytes: no `contains`, `startsWith` or `matches`. Either we add our own
   (`contains`, `startsWith`, `endsWith`, `matches`, `lower`, ... on
   bytes), or we give expressions a lossy string and attacks hide in
   the bytes that were replaced. The first is the only acceptable one,
   and it means a literal has to be written `b'/login'` unless our
   functions accept a string literal for a bytes argument.
2. **`matches` compiles its regular expression at every call**, and with
   the `regex` crate, not PCRE2: the syntax differs from `@rx` (no
   backreferences or lookaround) and the cost is far too high per
   request. We would register our own `rx()` that takes a literal,
   compiles it at load with the engine's regex, and is looked up by the
   literal.
3. **A variable that is a collection.** `ARGS` is a list of
   (name, value) pairs where a name can repeat; a SecLang rule runs its
   operator on every value and reports which one matched
   (`MATCHED_VAR`, `MATCHED_VAR_NAME`, the highlighted part in the audit
   log). In CEL that is `request.args.exists(a, a.value.contains(b'x'))`,
   and the expression returns only `true`. So a CEL rule has **no
   matched variable** unless we add something: a function that records
   what it matched (`matched(a)`), or we accept that `logdata` of a CEL
   rule can only use what the rule names itself. Exclusions
   (`SecRuleUpdateTargetById`, `ctl:ruleRemoveTargetById`), which CRS
   users rely on to silence false positives per argument, have nothing
   to attach to for the same reason.
4. **Transformations.** `t:urlDecodeUni,t:lowercase` apply to every
   value before the operator. In CEL they would be functions:
   `a.value.urlDecodeUni().lower()`. That reads well, but the
   `t:` actions of a `SecCelRule` then mean nothing and should be
   refused, and `multiMatch` has no equivalent.
5. **Errors.** In CEL an error absorbs: `err || true` is `true`, but
   `err || false` is an error. A WAF rule has to decide what an error
   does: it must not silently "not match" (an attacker who can cause the
   error turns the rule off). Proposed: a rule whose expression fails is
   logged once a minute like the storage failures, and counts as **not
   matched**, with a per-rule `onError` choice later. Without a type
   checker most errors would be typos found only in production, so the
   loader should at least check the names (`Program::references()`
   against the variables and functions we provide) and refuse unknown
   ones.
6. **Performance.** The current engine builds a plan per rule at load,
   prefilters, and skips rules whose variables are absent. A tree walker
   with name lookups and an allocation per intermediate value will be
   slower per rule than a SecLang rule; by how much is unknown (the
   crate publishes no numbers). It matters little for the use case (a
   site's ten own rules), and a lot if someone rewrites CRS in it. To be
   measured in a prototype before anything else is promised.
7. **Stability of the dependency.** Breaking API changes at almost every
   minor release, and four high-severity advisories in fourteen months
   (all denial of service in the parser or on deep expressions:
   GHSA-w5mq-phvp-8pqm, GHSA-grff-fjh9-2rc7, GHSA-rjfc-c5r6-rqj7,
   GHSA-wxwx-9fh7-5mrw). For us the expressions come from the operator's
   configuration, not from the network, so a parser bug is a failed
   reload and not an attack. With a hosting setup where site owners
   write their own rules, they are less trusted: a rule file is then
   input to fuzz, and the reload-validation step has to run outside the
   serving processes. The dependency would be an opt-in cargo feature
   (`cel`), pinned to an exact version, like `lua`.
8. **Dependency weight.** The default parser is generated by ANTLR and
   brings its runtime (about 30 crates without the default features, 40
   to 50 with them; estimated, not measured). The time types come from
   `chrono`. A hand-written parser exists behind a hidden feature and is
   called experimental.

## What a design would look like

- **Directive:** `SecCelRule "EXPRESSION" "ACTIONS"`. A new directive of
  the engine is not part of the compatibility contract (it changes no
  existing one), but rule sets that use it load in this engine only, as
  with `t:lua:`. The nginx connector needs nothing.
- **A new `RuleKind`** beside `SecRule`, `SecAction` and
  `SecRuleScript`: it has actions, a phase, an id, can start or continue
  a `chain`, and its "operator" is the program. The rule plan and the
  static analysis treat it as they treat a script rule: it reads
  unknown things unless `Program::references()` says otherwise.
- **The environment**, one per engine, built once: our functions on
  bytes, the transformations as functions, `rx()`, `ipMatch()`/`inCidr`,
  `pm()` perhaps. No `matches` of the crate (the `regex` feature off).
- **Variables** through the resolver, borrowed from the transaction, in
  a structured shape instead of SecLang's names:

  | CEL | SecLang |
  |---|---|
  | `request.method`, `request.uri`, `request.path`, `request.protocol` | `REQUEST_METHOD`, `REQUEST_URI`, `REQUEST_FILENAME`, `REQUEST_PROTOCOL` |
  | `request.headers` (map: lower-case name to list of values) | `REQUEST_HEADERS` |
  | `request.args`, `request.cookies` (lists of `{name, value}`) | `ARGS`, `REQUEST_COOKIES` |
  | `request.body` | `REQUEST_BODY` |
  | `remote.addr`, `remote.port`, `server.name` | `REMOTE_ADDR`, ... |
  | `response.status`, `response.headers`, `response.body` | `RESPONSE_*` |
  | `tx['name']`, `ip['name']`, `session['name']` | `TX:name`, `IP:name`, ... |

  A variable that the rule's phase does not have yet (`response.status`
  in phase 1) is refused at load.
- **Writes stay actions.** An expression has no side effects;
  `setvar:tx.score=+5` is in the action list as today.
- **Limits:** the iteration cap of the crate, set per engine; the
  nesting limit as the crate has it; expressions are compiled at load
  and a failure is a load error with the position the crate gives.

## Alternatives

- **Extend SecLang instead.** Most of the pain is the missing OR and the
  chain syntax. A small extension would cover the example above with no
  new language and no dependency: an operator that takes a boolean
  expression over other rules' results, or `SecRule ... "chain:or"`. It
  keeps `MATCHED_VAR`, transformations, exclusions and the plan. It does
  not give arithmetic, comprehensions or readable nesting.
- **A purpose-built expression language**, in the style of Cloudflare's
  `wirefilter`: typed fields declared up front, bytes as the main type,
  `matches` and `contains` on bytes, compiled to closures. It fits a WAF
  better than CEL on every point of the list above, and it is ours to
  write and maintain, with a syntax nobody knows yet. (wirefilter itself
  as a dependency was not evaluated: its maintenance state is not
  known.)
- **`cel-cxx`**, bindings to Google's C++ CEL: full conformance and a
  type checker, at the price of a C++ toolchain, Abseil and protobuf in
  the build. Against the direction of this project.
- **Lua** (`SecRuleScript`) already expresses anything. It is the
  comparison for performance and for "how hard is a complicated rule to
  write", and the honest question is what CEL gives beyond it: a
  condition on one line in the rules file, no side effects, and a
  language people know from Kubernetes.

## Opinion

CEL is attractive for the readability of the rule and for being a known
language. The crate is usable for it (shared programs, variables on
demand, references known at load), but the two things a WAF needs most
are the two it does not have: **bytes as first-class data** and **a
report of what matched**. Both can be built on top; they are most of the
work, and after them the rule author writes a dialect (our functions on
bytes, our variables), not portable CEL.

Suggested order, each step small enough to stop after:

1. A prototype behind a `cel` feature: the directive, ten variables, the
   bytes functions and `rx()`, no matched variable. Measure it against
   the same rule in SecLang and in Lua (`test/benchmark`), and write the
   five rules that motivated this in both languages to see whether they
   are in fact easier to read.
2. Decide on that evidence between CEL, a SecLang extension for OR, and
   doing nothing.
3. Only then: the matched value, the load-time name check, error policy,
   the full variable table, fuzz targets for the expression parser and
   the evaluation, documentation.

## Open questions for the owner

- Who writes these rules: the operator of the server, or the owners of
  the hosted sites? (It decides how much the parser's history of DoS
  bugs matters.)
- Is a rule without `MATCHED_VAR` and without per-argument exclusions
  acceptable for the first version?
- Must string literals work against request data without the `b` prefix?
- Is "loads in this engine only" acceptable for rule sets that use it?
