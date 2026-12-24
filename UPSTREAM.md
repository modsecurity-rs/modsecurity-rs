# How far the original projects have been read

This code started from C and C++ projects that keep getting fixes. This
file records the last commit of each that was read and checked against
this code, so the next check knows where to start.

| Project | Branch | Started from | Commits checked through | Checked on | Issues read on |
|---|---|---|---|---|---|
| [owasp-modsecurity/ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | `v3/master` | v3.0.17 (`1ebdc390`) | `3e7c72a5da28805b9b39b1f08da86eebe4b48aa1` (v3.0.19, 2026-12-21) | 2026-12-22 | 2026-12-01 |
| [owasp-modsecurity/ModSecurity-nginx](https://github.com/owasp-modsecurity/ModSecurity-nginx) | `master` | v1.0.4 (`28bfa42`) | `a09a58221eff802d6afd61665fa248cc20a74152` (v1.0.6, 2026-12-21) | 2026-12-22 | 2026-12-01 |
| [libinjection/libinjection](https://github.com/libinjection/libinjection) | `main` | v4.0.3 (data and tests) | `40946c5c6a0800a6d6c77d829635e66a6353a934` (v4.0.3, 2026-11-23) | 2026-12-15 | not read |
| [owasp-modsecurity/secrules-language-tests](https://github.com/owasp-modsecurity/secrules-language-tests) | `master` | `f73c730` | `f73c73027ef49ccf99c7911744929a71d15ff419` (2026-09-29) | 2026-12-15 | not read |

What each row covers:

- **ModSecurity** (`crates/`, except `crates/libinjection`). The
  commits after v3.0.17 were checked: 37 up to 2026-12-10, the 67 of
  3.0.18, with its 18 security advisories, and the 155 of 3.0.19, with
  its 45. `test/test-cases/regression` and
  `test/test-cases/data` are the library's of the commit in the table,
  plus this project's own files (`diff -rq` against a checkout shows
  them); `modsecurity.conf-recommended` is the library's. One case
  differs on purpose: the last of
  `collection-regular_expression_key_escape.json` ("a malformed pattern
  in the rule must not crash") expects the rule `SecRule IP:/x(/` to
  load and match nothing; here it expects the configuration to be
  refused, as every selector whose regular expression does not compile
  is (`MIGRATION.md`, "Invalid regular expressions in selectors"). One
  file of 3.0.19 is not here,
  `request-body-parser-multipart-arguments-limit.json`: one of its 16
  cases expects `ARGS_COMBINED_SIZE` as `22.0...` in the debug log, and
  this engine has `22` (`MIGRATION.md`, "Two sizes are whole numbers");
  its cases are in two tests of the engine. Two things of 3.0.19 are
  not taken, each for the owner to decide: the warnings a load returns
  without an error (a `skipAfter` without its `SecMarker`, a setting a
  later load changes), which the C API here has no way to give; and an
  outer blocking `SecDefaultAction` kept on a merge under an inner
  `pass`. The library reports the version 3.0.19. Two C++ tests of the
  library itself (`test/rules_set`, `test/shared_files`) are not run:
  their cases are unit tests here. What the checks changed here is in
  `CHANGELOG.md`, "Fixes from upstream"; the advisories this code
  did not have, each checked by its tests or by reading the code:
  - 3.0.19: GHSA-rgrg-m6jp-jjcg (the engine compares a value before and
    after each transformation, so a wrong report of one does not hide a
    stage from `multiMatch`); GHSA-44j9-r678-m47c (the media type of a
    response was already without the blanks around it);
    GHSA-9rc3-6x6f-c8qw (the libxml2 the engine needs, 2.14 and later,
    already fails such a body; the engine now also checks the last call
    of the parser); GHSA-9cv2-877h-9hmm (the JSON reader reads nothing
    after the top-level value); GHSA-5xf6-vj93-f8mr (a parameter of
    Content-Disposition given again after an empty one was already
    refused).
  - 3.0.18: GHSA-36c5-qm92-2fc5 (a collection record is found by its key
    as bytes, and the selector runs on the names of its variables);
    GHSA-7hxp-rxw5-4wmh (a refused part header ends the parsing, so it is
    read once); GHSA-vgfq-qpqm-wp66 (`FILES_TMP_CONTENT` is read from the
    file as uploaded); GHSA-j87m-vm3f-93p4 (`@pm` is the `aho-corasick`
    crate); GHSA-2h3m-xwfc-8qw3 (the rules of phase 4 already ran without
    the body); and the advisories of 3.0.18 without a test: the libxml2
    document of the XML-into-ARGS parser is freed with its context; the
    origins of `MATCHED_VAR` and a lookup among 16,000 cookies are linear
    (measured); `whoAmI` is a `OnceLock`; `GEO:REGION` of a legacy GeoIP
    database (not supported).
  - `v3/master` after 3.0.17: values are appended to a list, not put at
    its front (#3749); the XML parser context of `ARGS` is freed with its
    owner (#3633); a body cut short closes and deletes its file (#3632).
- **ModSecurity-nginx** (`connectors/nginx`). Every commit after v1.0.4
  was checked: the seven before 2026-11-20 change `README.md` and
  `SECURITY.md` only; the 102 of 1.0.5, with its 12 security
  advisories, and the 17 of 1.0.6 (nine fixes) were each tried against
  this module through nginx. The
  module's own tests (`tests/*.t`, Perl) are read for their cases and
  not run: the cases are in `test/nginx/bypass.sh`. What the checks
  changed here is in `CHANGELOG.md`, "Fixes from upstream"; what of the C
  module is not here (its directive `modsecurity_early_hints`, and what
  of 1.0.6 is left for the owner to decide) is in
  `connectors/nginx/MIGRATION.md`, "What the C module does that this one
  does not". What this module did not have: of 1.0.6, a request an
  internal redirect takes under `satisfy any` to a location with rules
  of its own (already inspected with those rules), phase results that
  can be dropped, an intervention that does not end the transaction, a
  second status line after a deny of phase 4, and a transaction id as a
  C string; of 1.0.5, the response of the backend after an intervention
  of phase 3, the body of a request nginx refuses with a 413 for its
  `Content-Length`, and an HTTP/2 request without `:method`; of the
  master after 1.0.4, the `Server` header with a NUL byte, a zero
  `Content-Length`, `Connection` over HTTP/2 and HTTP/3, "HTTP 3.0",
  `Transfer-Encoding` and `Connection` as nginx sends them, the absolute
  `Location`, and the leaks and unchecked results of the C code (#385,
  #386, #397, #411, #414, #417, #421, #423, #427, #428, #429).
- **libinjection** (`crates/libinjection`). The SQL injection detector is
  a reimplementation that keeps libinjection's tokenizer, folding and
  data: its keyword table and fingerprints, the test suites in
  `testdata/sqli-suite` and `testdata/html5`, and the corpora in
  `testdata/*/positive` and `negative` are those of the commit in the
  table (two sqlmap corpora and the shazzer corpus are sampled; one HTML5
  case differs on purpose, see the crate's `README.md`). The XSS detector
  is this project's own algorithm, so a fix of libinjection's XSS code is
  checked by its test inputs, not by its diff: the cases of 4.0.2 and
  4.0.3 (TAB, LF and CR inside a URL scheme, `&Tab;` and `&NewLine;`,
  character references above 255) give the same verdict here. On
  2026-12-15 the verdicts of both detectors were compared with the C
  library of that commit on the corpora and on 1.5 million generated
  values; `MIGRATION.md` lists every difference (`@detectXSS`,
  `@detectSQLi`).
- **secrules-language-tests** (`test/test-cases/secrules-language-tests`,
  the unit tests of operators and transformations). The files here are
  identical to the commit in the table, which is the one the C++ library
  pins.

## Doing a check

1. List the commits after the one in the table:
   `git log --no-merges <commit>..origin/<branch>` in a clone of the project.
2. Bring in the tests first. For ModSecurity, copy the files of
   `test/test-cases` that changed since the commit in the table and run
   `cargo test`: a test that fails is a difference to explain. For
   libinjection, compare its `tests/` and `data/` with
   `crates/libinjection/testdata`.
3. For each bug fix without a test, decide whether this code has the bug.
   Reproduce it with a test where a test can tell; a bug that both
   projects share does not show in a comparison with the C/C++ code.
4. Fix what is real here, each fix with a regression test and an entry in
   `MIGRATION.md` (or `connectors/nginx/MIGRATION.md`).
5. Update the table in the same series of commits: the new commit, its
   date, and the day of the check.

A check is worth doing before every release and at least once a month.
