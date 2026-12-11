# How far the original projects have been read

This code started from two C/C++ projects that keep getting fixes. This
file records the last commit of each that was read and checked against
this code, so the next check knows where to start.

| Project | Branch | Started from | Commits checked through | Checked on | Issues read on |
|---|---|---|---|---|---|
| [owasp-modsecurity/ModSecurity-nginx](https://github.com/owasp-modsecurity/ModSecurity-nginx) | `master` | v1.0.4 (`28bfa42`) | `e661e1231f110450a1df45e6fa258f2d2114b397` (2026-12-10) | 2026-12-11 | 2026-12-01 |
| [owasp-modsecurity/ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | `v3/master` | v3.0.17 (`1ebdc390`) | not checked after v3.0.17 | - | 2026-12-01 |

Notes on the state above:

- **ModSecurity-nginx:** the commits from 2026-11-20 to `e661e12` were
  checked one by one. The commits between v1.0.4 and 2026-11-20 were not.
  What came of the check is in `connectors/nginx/MIGRATION.md`, "Fixes of
  the C module after 1.0.4 that are here too".
- **ModSecurity:** only the open issues were read (`REVIEW.md`, "Upstream
  issues"). The commits after v3.0.17 were never read. The head of
  `v3/master` on 2026-12-11 was `ce17afcd0539ab4ed83a4fbe3e53a75ab394404b`.

## Doing a check

1. List the commits after the one in the table:
   `git log --no-merges <commit>..origin/<branch>` in a clone of the project.
2. For each bug fix, decide whether this code has the bug. Reproduce it
   with a test where a test can tell; a bug that both projects share does
   not show in a comparison with the C/C++ code.
3. Fix what is real here, each fix with a regression test and an entry in
   `MIGRATION.md` (or `connectors/nginx/MIGRATION.md`).
4. Update the table in the same series of commits: the new commit, its
   date, and the day of the check.

A check is worth doing before every release and at least once a month.
