# ModSecurity-nginx C → Rust migration notes

Source: ModSecurity-nginx v1.0.4 (commit `28bfa42`).

## Layout

| C | Rust |
|---|---|
| `src/ngx_http_modsecurity_common.h` | `src/context.rs` (versions, `Ctx`, `MainConf`, `LocConf`) |
| `src/ngx_http_modsecurity_module.c` | `src/module.rs` (module, directives, configuration), `src/context.rs` (the request context), `src/intervention.rs` |
| `src/ngx_http_modsecurity_access.c` | `src/access.rs` |
| `src/ngx_http_modsecurity_header_filter.c` | `src/header_filter.rs` |
| `src/ngx_http_modsecurity_body_filter.c` | `src/body_filter.rs` |
| `src/ngx_http_modsecurity_log.c` | `src/log.rs` |
| the accesses to nginx's structures, throughout the C files | `src/nginx.rs` (`Request`, `Log`, `Buffers`) |
| `config` (nginx build glue) | `Cargo.toml` + `build.rs` (ngx-rust / nginx-sys) |
| `src/ddebug.h` | the `ddebug` cargo feature (rule set dumps while merging) |

## Design

- **nginx bindings**: `nginx-sys`/`ngx` (ngx-rust) generate the nginx
  structures for the configured nginx tree; the module, its directives and
  its `ngx_http_module_t` are static tables equivalent to the C ones, and
  the on/off directives use nginx's own `ngx_conf_set_flag_slot`, so
  directive errors are reported identically.
- **libmodsecurity**: the C module calls the C API (`msc_*`); the port uses
  the Rust API of the libmodsecurity port directly (same operations, same
  order). The module therefore embeds the engine instead of linking
  `libmodsecurity.so.3`.
- **Ownership**: the `ModSecurity` instance (main conf) and each location's
  `RulesSet` are allocated in nginx's configuration pool and dropped by pool
  cleanups (C: `cleanup_instance`/`cleanup_rules`). The per-request context
  (with its `Transaction`) is boxed and dropped by a request pool cleanup,
  which is also how the context is found again after nginx resets module
  contexts (C: the realip-style lookup in
  `ngx_http_modsecurity_get_module_ctx`).
- **Lifetimes**: a Rust `Transaction` borrows its `ModSecurity` and
  `RulesSet`; they live in the configuration pool, which outlives every
  request of the cycle, so the borrow is extended to `'static` in
  `create_ctx` (documented `SAFETY` there) — the same contract the C module
  relies on with raw pointers.
- **Logging**: the transaction's log callback data is the request's
  connection log, as in C; messages are written with
  `ngx_log_error_core(level, log, 0, "%s", msg)`, so nginx truncates them the
  same way.

## Differences from the C module

- The PCRE (v1) allocator hooks (`ngx_http_modsecurity_pcre_malloc_init/
  done`) are not ported: they only exist for nginx built with legacy PCRE
  (they compile to no-ops with PCRE2, the default since nginx 1.21.5) and the
  Rust libmodsecurity uses PCRE2 with its own allocator.
- `delayed_intervention`, declared but never used in the C context, is not
  carried over.
- Crash paths of the C code fail cleanly instead: a failed request-pool
  cleanup registration or `$modsecurity_transaction_id` evaluation returns
  500 (C returns `NGX_CONF_ERROR` cast to a context pointer).
- The redirect `Location` value is copied into the request pool (C hands
  nginx the `malloc`ed string from libmodsecurity and never frees it), and
  the pushed header element is zero-initialised.
- A request body rejected part way (`SecRequestBodyLimit` with `Reject`,
  crossed before the last buffer of a body nginx holds in memory) records
  the intervention, as the earlier phases do. The C module returned the
  status without recording it: with an `error_page` for that status, the
  redirected request found the context still waiting for its body, gave
  ModSecurity the body again, was rejected again, and nginx answered with
  its own error page instead of the configured one; the error page's
  response was also inspected as if it were the request's. The intervention
  after the request body phase is recorded too. Checked by
  `test/nginx/smoke.sh` ("a request body rejected part way gets its
  error_page").
- A response body rejected part way (`SecResponseBodyLimit` with
  `Reject`, crossed before the last buffer) ends the request: the headers
  are out by then, so nginx closes the connection, as after the last
  buffer. The C module ignored an intervention in the middle of the body
  once the headers were sent: the client got the whole response, with the
  reject logged for every buffer that followed. Checked by
  `test/nginx/smoke.sh` ("a response body over SecResponseBodyLimit is not
  sent on").
- A request body nginx cannot read (an invalid chunked body, for one)
  ends the request with nginx's error and its `error_page`, as without
  ModSecurity. The C module marked the body as read before asking nginx
  for it, and when nginx failed while reading it later, the context still
  said it was being read: the error page's request either inspected the
  partial body, or waited for a body that would not come and kept the
  reference to the request that reading it had taken. The client got no
  answer, or nginx's own error page instead of the configured one, and the
  connection was not closed until nginx stopped ("open socket left").
  Checked by `test/nginx/smoke.sh` ("an unreadable request body gets its
  error_page", with nginx failing before and while ModSecurity waits).
- **The protocol of an HTTP/3 response.** *C module:* the response is
  given to ModSecurity as "HTTP 2.0" over HTTP/2 and as "HTTP 1.1"
  otherwise, so also over HTTP/3. *Port:* "HTTP 3.0" for a request that
  came over HTTP/3 (`RESPONSE_PROTOCOL`, and the status line of the audit
  log). Not run: the nginx used for the tests is built without HTTP/3.

C behaviour kept on purpose: the location merge appends the parent's rules
after the child's (`msc_rules_merge(child, parent)`), the default `Server`
value passed to ModSecurity includes its terminating NUL byte (the C code
uses `sizeof`), and `Content-Length` is not cleared (commented out in C).

## Verification

- OWASP CRS v4.8.0 regression suite (go-ftw 1.0.3, nginx-overrides, the
  configuration of CRS's own `modsec3-nginx` CI service): 3876/3876 pass
  through nginx 1.28.0 with this module, as with the C module. The
  ModSecurity log lines of a full run are identical to those of the C
  module on the same library (27,231 lines; the only differences seen came
  from the test backend occasionally resetting connections on large request
  bodies, which happens with either module).
- `cargo clippy --all-targets` and `cargo fmt --check` are clean.

## Gaps

- The C module's own nginx-tests suite (`tests/*.t`, Test::Nginx) has not
  been run against this module yet (see README for how to run it).
