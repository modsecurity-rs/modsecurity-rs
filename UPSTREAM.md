# How far the original projects have been read

This code started from C and C++ projects that keep getting fixes. This
file records the last commit of each that was read and checked against
this code, so the next check knows where to start.

| Project | Branch | Started from | Commits checked through | Checked on | Issues read on |
|---|---|---|---|---|---|
| [owasp-modsecurity/ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | `v3/master` | v3.0.17 (`1ebdc390`) | `ce17afcd0539ab4ed83a4fbe3e53a75ab394404b` (2026-12-10) | 2026-12-11 | 2026-12-01 |
| [owasp-modsecurity/ModSecurity-nginx](https://github.com/owasp-modsecurity/ModSecurity-nginx) | `master` | v1.0.4 (`28bfa42`) | `e661e1231f110450a1df45e6fa258f2d2114b397` (2026-12-10) | 2026-12-11 | 2026-12-01 |
| [libinjection/libinjection](https://github.com/libinjection/libinjection) | `main` | v4.0.3 (data and tests) | `40946c5c6a0800a6d6c77d829635e66a6353a934` (v4.0.3, 2026-11-23) | 2026-12-11 | not read |
| [owasp-modsecurity/secrules-language-tests](https://github.com/owasp-modsecurity/secrules-language-tests) | `master` | `f73c730` | `f73c73027ef49ccf99c7911744929a71d15ff419` (2026-09-29) | 2026-12-11 | not read |

What each row covers:

- **ModSecurity** (`crates/`, except `crates/libinjection`). The 37
  commits after v3.0.17 were checked. `test/test-cases/regression` and
  `test/test-cases/data` are the library's of the commit in the table,
  plus this project's own files (`diff -rq` against a checkout shows
  them); `modsecurity.conf-recommended` is the library's. One case
  differs on purpose: the last of
  `collection-regular_expression_key_escape.json` ("a malformed pattern
  in the rule must not crash") expects the rule `SecRule IP:/x(/` to
  load and match nothing; here it expects the configuration to be
  refused, as every selector whose regular expression does not compile
  is (`MIGRATION.md`, "Invalid regular expressions in selectors"). What the check
  changed here is in `MIGRATION.md`, "Changes of the C++ library after
  3.0.17 that are here too".
- **ModSecurity-nginx** (`connectors/nginx`). Every commit after v1.0.4
  was checked: the seven before 2026-11-20 change `README.md` and
  `SECURITY.md` only. What the check changed here is in
  `connectors/nginx/MIGRATION.md`, "Fixes of the C module after 1.0.4
  that are here too".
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
  character references above 255) give the same verdict here.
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
