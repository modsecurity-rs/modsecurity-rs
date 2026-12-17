# Design note: specializing the rule plan at load time

Status: done; this note is the record of the work. Step 0 (the
measurement) said to go on: see "Step 0: result". Step 1 (the analysis,
reporting only) is `crates/modsecurity/src/rules_set/analysis.rs`, whose
module documentation is the soundness argument, and
`modsec-rules-check --analyze`. It corrected this note in several
places: see "Step 1: result, and what it corrected". Step 2 (the
evaluation follows a folded plan) is built: see "Step 2: result". Step 3
is closed without being built: see "Step 3: not built". All four are of
2026-12-02. On 2026-12-14 the keys a connector sets were taken into
account: see "Keys the connector sets". The open questions at the end
are answered.

## The idea

A rule set is known before the first request, and part of what it does
for every request has an answer that never changes. OWASP CRS is the
clearest case. Its paranoia level is a TX variable that the configuration
sets once; then 176 rules of the form

    SecRule TX:DETECTION_PARANOIA_LEVEL "@lt 2" "id:942013,phase:1,pass,nolog,skipAfter:END-REQUEST-942-..."

ask, on every request and in every phase, whether the rules up to a
marker apply. Before them, 21 rules of REQUEST-901 give a default to each
setting the configuration left out (`SecRule &TX:x "@eq 0" ...
setvar:tx.x=...`).

In the profile of one benign request at paranoia level 1 (in the
`REVIEW.md` of e94f39f), 44 of the 85 rules that match are such checks,
236 further rules are stepped over one at a time because of them, and
reads of TX are about 8% of the time. The engine interprets the same
decisions again for each request.

The plan (`rules_set::plan`) is already compiled once per rule set. The
proposal is a pass after that compilation that works out what is constant
and leaves a plan without the work whose outcome is known:

- a rule that can never match is removed;
- a rule that always matches and only assigns TX variables or skips
  becomes the assignment (no operator, no macro expansion, no message),
  and the rules it always skips are removed;
- everything else stays as it is.

This is not a cache: nothing is stored or looked up per request. The
rules are not in the plan.

## What may be folded

The pass walks the plan in the order of evaluation (phase 1 to 5, each
in file order) with an abstract state of the TX collection: for each key,
*absent*, *the value v*, or *unknown*. At the start every key is absent.
(Corrected after step 2: the keys a connector sets before the rules are
not absent. See "Keys the connector sets", below.)

**A rule is decidable** when all of these hold:

1. Its targets are only `TX:key` and `&TX:key` with literal keys, and
   every one of those keys is known (absent or a value) in the state.
2. Its operator is one whose result depends only on the value and the
   parameter, and the parameter is a literal or has only `%{tx.key}`
   macros of known keys. Start with `@eq`, `@lt`, `@le`, `@gt`, `@ge`,
   `@streq`, `@within`, `@rx`; the pass runs the real operator on the
   known value, so there is no second implementation of any of them.
3. Every rule of its chain is decidable.
4. Its actions are from a closed list: `pass`, `nolog` / `noauditlog`,
   `setvar` on TX with a literal key and a foldable value, `skipAfter`,
   `skip`, and the ones that describe the rule (`id`, `phase`, `tag`,
   `ver`, `rev`, `severity`, `msg`, `t:`). The actions that
   `SecDefaultAction` and `SecRuleUpdateActionById` give it count too
   (they are in its `Link`). A rule that logs, disrupts, captures, or
   touches anything but TX is never folded.
5. No `ctl:ruleRemoveById`, `ctl:ruleRemoveByTag` (or a rule's
   `SecRuleScript` / `exec`) anywhere in the rule set could remove or
   precede it in a way the pass cannot see: see "What stops the pass".

**A decidable rule that does not match** is removed.

**A decidable rule that matches** is replaced by its effect: a new plan
step `Step::Assign` with the TX writes (values already computed), in the
rule's place, so that every other rule sees the value at the same moment
as today. The state takes the writes. If it has `skipAfter:M` (or
`skip:N`), the steps up to the marker are removed and the state does not
take their effects.

**Any other rule** stays. The state loses what it may write:

- a `setvar` on TX with a literal key makes that key unknown;
- a `setvar` whose key has macros makes every key that starts with the
  key's literal prefix unknown (`tx.header_name_920450_%{tx.0}` only
  touches keys with that prefix; a key that starts with a macro touches
  all);
- `capture` makes `0` to `9` unknown; an operator that can fail makes
  `MSC_PCRE_ERROR` and `MSC_PCRE_LIMITS_EXCEEDED` unknown (simplest:
  those keys are never known).

A kept rule with `skipAfter` or `skip` may or may not skip. The rules up
to its marker stay, analysed with the state of "it did not skip"; at the
marker the state is the join of both paths (a key is known only if both
agree). `allow` ends the walk of the phases it covers in the same way: the
rules after it stay, and nothing they write is known later.

At the end of each phase the state carries to the next: TX lives as long
as the transaction.

## What stops the pass

The pass must be sound: if it cannot prove an answer, the rule stays.
These make it give up, for a part or for all of the rule set:

- **Lua** (`SecRuleScript`, `exec`, `@inspectFile` with a script): a
  script can write any TX key (`m.setvar`). From the first one in
  evaluation order, every key is unknown.
- **`ctl:ruleRemoveById`, `ctl:ruleRemoveByTag`**: a rule they can name
  may be removed for one request, so it has no fixed outcome. The ids,
  ranges and tags named by every such action in the rule set (any, if a
  macro is involved) are excluded from folding. In CRS these are the
  application exclusion rules; none names the paranoia checks.
- **Conditional writes**: `SecRule REQUEST_URI "@beginsWith /admin"
  "setvar:tx.blocking_paranoia_level=3"` is a kept rule, so the key is
  unknown after it and nothing that reads it is folded. That is the
  correct outcome, and it is the price of a per-request paranoia level.
- **The C API and the Rust API cannot write TX** from outside the rules
  (checked: the writers are `setvar`, `capture`, the regex error flags
  and Lua), so there is no hidden writer.

A merged rule set (an nginx location) has its own plan, compiled after
the merge, so the pass sees the rules a request will actually run.

## What changes for a user

Nothing in the outputs: interventions, the audit log, the rule messages
and the values rules see are the same, because the folded rules log
nothing and the TX values are assigned at the same points.

The debug log changes: a folded rule leaves no lines. So the pass applies
only when the debug log would not show those lines anyway (a level below
4; at 4 and above the plan is the full one). That keeps the debug log a
description of what a rule set does, at the cost of a slower engine while
debugging.

## The same analysis as a linter

The state the pass computes answers questions a rule author has, at no
extra cost, for `modsec-rules-check` and for a load-time report:

- rules that can never run (after an unconditional `skipAfter`, or with
  a condition that is always false);
- a `TX:key` that is read and never written anywhere;
- a `skipAfter` whose marker does not exist (today: a run-time message);
- a chain that is opened and never continued.

## Verification

The folded plan and the full plan must be indistinguishable:

1. **A switch for tests** (not a directive) that compiles the full plan.
   A test harness runs the same requests through both and compares the
   interventions, the rule messages, the audit log entry and the final
   TX collection, key by key.
2. Run it on the differential corpus at paranoia levels 1 to 4, on the
   CRS regression requests, and as a fuzz target (the transaction target
   with both plans).
3. The upstream regression and unit suites, and CRS through nginx, with
   the pass on.
4. A property test on generated rule sets made only of TX rules,
   `setvar`, `skipAfter` and markers, where the full plan is the oracle.

## Steps

0. **Measure first** (done, see the result below). Count, from the plan and one debug log per
   paranoia level, how many rule evaluations and skipped steps the rules
   above would remove for CRS, and time a hand-specialized CRS (the
   paranoia checks deleted from the files, the 901 defaults written as
   plain `SecAction`s) against the stock one with the interleaved
   benchmark. If the gain is under about 3%, stop here and keep only the
   linter.
1. The abstract state and the walk, reporting only (no change to the
   plan): this is the linter, and it shows what would be folded (done,
   see the result below).
2. `Step::Assign`, removal of never-matching rules, static `skipAfter`.
   The comparison harness of the verification section (done, see the
   result below).
3. Macro parameters with known keys (not built, see below; chains and
   `skip:N` came with steps 1 and 2).
4. Record the numbers and the limits in the commit message.

## Step 0: result

A script rewrote a copy of CRS 4.8 as the pass would (the paranoia
checks deleted, with the rules they always skip; the 20 defaults of
REQUEST-901 as `SecAction`s). At paranoia level 1 that leaves 501 of 798
rules, at level 4 621 of 799. On the 60 requests of the differential
corpus the stock and the rewritten rule set give the same interventions
and the same log lines at both levels (apart from the files' paths and
line numbers).

The same library with both rule sets, five interleaved rounds, median
transactions per second (the control is the stock rule set again):

| Scenario | stock | rewritten | gain | control |
|---|---|---|---|---|
| upstream, PL1 | 5562 | 6601 | +18.7% | -0.6% |
| corpus, PL1 | 4730 | 5390 | +14.0% | -0.7% |
| corpus, PL4 | 2841 | 3091 | +8.8% | -0.4% |

The pass should do a little better than the rewrite on the defaults (an
assignment instead of a `SecAction`), and will not have the rewrite's
lower load time and memory: it still parses the rules it then leaves out
of the plan.

## Step 1: result, and what it corrected

`rules_set::analysis::analyze` reports, for OWASP CRS 4.8 (in plan steps;
a chain is one step):

| | rules | kept | never match | always match | never evaluated |
|---|---|---|---|---|---|
| level 1 | 593 | 226 | 82 | 74 | 211 |
| level 4 | 594 | 371 | 192 | 29 | 2 |

At level 1, 367 of 593 steps have a fixed outcome. All 176 paranoia
checks are decided at both levels (level 1: 44 never match, 44 always
match, 88 never evaluated; level 4: all never match), and the 20 defaults
of REQUEST-901. A test runs generated rule sets through the engine and
checks every claim of the analysis against what happened (2,000 rule sets
in the suite; 150,000 once by hand).

The linter finds in CRS seven TX keys that are read and never written
(`MAX_NUM_ARGS`, `ARG_NAME_LENGTH`, `ARG_LENGTH`, `TOTAL_ARG_LENGTH`,
`MAX_FILE_SIZE`, `COMBINED_FILE_SIZES`, `ENABLE_DEFAULT_COLLECTIONS`: the
optional settings of crs-setup), no missing marker and no open chain.

What this note had wrong or left out, as the analysis now does it:

1. **`ctl:ruleRemoveByTag=OWASP_CRS` names every paranoia check** (the
   note said none is named). Excluding what a `ctl` removal may name would
   fold nothing. The analysis follows both ways instead: a rule that may
   be removed and always matches either ran or was removed, and a rule is
   never evaluated only if whatever removes the skipping rule removes it
   too (in CRS it does: they share the tag). **For step 2:** a folded
   rule that is `removable` must still honour the removal at run time;
   only rules that are never evaluated can simply be dropped.
2. **`severity` is not a describing action**: it raises
   `HIGHEST_SEVERITY`. A rule with it is kept.
3. **`pass` is not a no-op**: it drops a pending intervention. **For step
   2:** the folded step keeps that, or gives it up as a recorded
   deviation.
4. **A phase can end early** (a disruptive action; an intervention
   pending from an earlier phase lets the next phase run one rule). The
   analysis models the paths this leaves; the note did not mention it.
5. **The analysis assumes no phase is left out before a later one runs.**
   A server that skips the request body phase and runs the response
   phases would see a folded plan without the skipped phase's writes.
   **For step 2:** a run-time guard (the transaction knows which phases
   ran, and uses the full plan otherwise).
6. **`skip:N` counts steps.** **For step 2:** a step within the reach of
   a kept rule's `skip` cannot be removed or merged without keeping the
   count.
7. **`ctl:ruleRemoveTargetById/ByTag` with a TX target** changes what a
   TX rule reads: the rules it may name are kept.
8. The numbers of step 0 (798 rules, 234 skipped) count each rule of a
   chain; the plan has 593 steps and 211 are never evaluated (238 with
   the chained rules).

## Step 2: result

`Plan` has, next to the steps of each phase, its folded steps
(`rules_set::plan`); `eval::phase` has one gate and two kinds of step
that pass it (a rule, and `Step::Assign` for a rule that always matches);
`Transaction::evaluate_phase` chooses the list. OWASP CRS 4.8 without the
29 markers of each phase: 300 of 593 steps at level 1, 400 of 594 at
level 4.

The library against its parent commit, five interleaved rounds, median
transactions per second (the control is the parent again):

| Scenario | parent | folded | gain | control |
|---|---|---|---|---|
| upstream, PL1 | 5193 | 6772 | +30.4% | -3.4% |
| corpus, PL1 | 4267 | 5307 | +24.4% | 0.0% |
| corpus, PL4 | 2500 | 2889 | +15.6% | +2.2% |

By the best round the gains are 29.9%, 24.7% and 12.6%. The median
latency of the upstream request goes from 189 to 145 µs. This is more
than the rewritten rule set of step 0 gave, because an always matching
rule is an assignment here and was a `SecAction` there.

When folding applies, and what guards it:

- a rule set is folded when it has no debug log or a level below 4 (the
  log would lack the lines of folded rules);
- a phase with an evaluated rule that has `skip:N` is not folded;
- a transaction follows the folded steps of a phase only while its
  phases were evaluated in order, each once, none left out (the
  connection phase may be, when it has no rule), and no intervention is
  pending when the phase starts. Otherwise the phase follows all its
  steps, which is always right.

What building it corrected in the analysis of step 1:

- `Phase::Uri` is evaluated by no transaction, and the walk went through
  it: its markers ended a `skipAfter` that a transaction is still
  following.
- A rule with a negated operator and `capture` writes `TX:0` when the
  operator matches, so it is not "never matching": it is kept.

Verification: both plans compared on generated rule sets after every
call (interventions, the skip state, the whole TX collection, rule
messages, server log, audit entries; 7,500 rule sets in the suite,
1,500,000 once by hand, with phases left out, repeated and out of order)
and on CRS at levels 1 and 4; the upstream regression suite a second
time with folding forced; the outputs and audit logs of the differential
corpus equal to the parent's; the fuzz targets; CRS through nginx.

Known cost: compiling the plan of CRS takes 11 to 15 ms instead of
0.25 ms, once per rule set (per merged nginx location). A server compiles
it when its rules are complete: `RulesBuilder::build` gives the `Rules`
with their plan. The C API's rule set (`RulesSet` of
`crates/modsecurity-capi/src/rules_set.rs`, not an engine type) holds a
`RulesBuilder` and builds it the first time the rules are needed: at the
end of `msc_rules_merge`, or else when the first transaction is created.
Adding rules to it afterwards makes it a builder again, built again when
next needed.

## Keys the connector sets

The analysis took every key as absent at the start, but a connector may
set keys before the rules run (`Transaction::set_tx_var`, nginx's
`modsecurity_tx_var`). A rule that read only such a key, the JA4
fingerprint of the nginx README for instance, was folded away as never
matching, or its `!@rx` as always matching. The tests did not see it: they
run with the debug log at level 9, which turns folding off.

Two parts make it right:

- **The connector declares its keys** (`RulesBuilder::declare_tx_vars`, before
  `build`; the nginx connector declares those of `modsecurity_tx_var`).
  A declared key is unknown at the start of the connection phase and again
  at the start of the request headers phase (it may be set after the
  connection phase), so the rules that read it are kept and the others
  are still folded.
- **A key set without a declaration unfolds the transaction.** The
  analysis lists every key the rules read or write (`Report::tx_keys`);
  `set_tx_var` on one of them that was not declared makes the transaction
  follow all the steps (`Plan::relies_on`), as a pending intervention
  does. That is right and slower, for a connector that does not declare.

## Step 3: not built

Step 3 was to decide rules whose operator parameter has a macro of a
known TX key. OWASP CRS 4.8 has ten rules with a TX target and a macro
parameter. Nine compare a value of the request (an anomaly score with its
threshold, a random number with the sampling percentage), which no
analysis decides; one is decidable (901's check that the detection level
is not below the blocking level). One rule evaluation less per request
does not pay for more cases in the analysis.

What is left that is constant in CRS: the score aggregation rules
(`SecRule TX:BLOCKING_PARANOIA_LEVEL "@ge N" "...,setvar:'tx.x=+%{tx.y}'"`,
32 of them). Their condition is known and their effect is not. The ones
that never match are folded (24 at level 1); the ones that always match
(8 at level 1, 32 at level 4) are evaluated in full. A step that skips
their operator and runs their actions would save a comparison each: not
measured, and estimated under 2%.

## Open questions

None is left open:

- The debug-level rule above (full plan from level 4), or always fold and
  write one line per folded rule at load? The rule stayed: a rule set
  whose debug log is at level 4 or above is not folded
  (`Folding::Unlogged` in `rules_set::plan`).
- Should a rule set that the pass could not fold at all say so at load
  (for example "a Lua script makes TX unknown from rule 1000")? Not done:
  loading says nothing, and `modsec-rules-check --analyze` prints what
  the analysis found for each phase.
- `SecRuleUpdateTargetById` and friends: confirmed, they are applied when
  the plan is compiled (the targets of a rule's `Link`), so they need
  nothing more. `ctl:ruleRemoveTargetBy*` with a `TX` target keeps the
  rules it may name (item 7 of "Step 1: result, and what it corrected").
