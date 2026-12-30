# ModSecurity-nginx C → Rust migration notes

Source: ModSecurity-nginx v1.0.4 (commit `28bfa42`), checked since
against every commit up to 1.0.6 (`UPSTREAM.md`); what was taken from
its releases is in `CHANGELOG.md`, "Fixes from upstream".

## Layout

| C | Rust |
|---|---|
| `src/ngx_http_modsecurity_common.h` | `src/context.rs` (versions, `Ctx`, `MainConf`, `LocConf`) |
| `src/ngx_http_modsecurity_module.c` | `src/module.rs` (module, directives, configuration), `src/context.rs` (the request context), `src/intervention.rs` |
| `src/ngx_http_modsecurity_access.c` | `src/access.rs` |
| `src/ngx_http_modsecurity_header_filter.c` | `src/header_filter.rs` |
| `src/ngx_http_modsecurity_body_filter.c` | `src/body_filter.rs` |
| `src/ngx_http_modsecurity_log.c` | `src/log.rs` |
| — | `src/variables.rs` (the nginx variables `$modsecurity_*`, new) |
| — | `src/lib.rs` (the crate root: its modules and the module's documentation) |
| the accesses to nginx's structures, throughout the C files | `src/nginx.rs` (`Request`, `Buffers`), and `connectors/nginx-common` for what the fingerprint module uses too (`Log`, `catch_panic`, `pool_move`) |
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
- **Ownership**: the `ModSecurity` instance (main conf) and the rules of
  each level (http, server, location: `LevelRules { own:
  Option<RulesBuilder>, built: Option<Arc<Rules>> }`, the rules of the
  level's own directives, then the rules built from them and from its
  parent's; a level without directives of its own shares the rules of
  its parent) are
  allocated in nginx's configuration pool and dropped by pool
  cleanups (C: `cleanup_instance`/`cleanup_rules`). The per-request context
  (with its `Transaction`) is allocated in the request pool and dropped by
  a cleanup of the pool, which is also how the context is found again after nginx resets module
  contexts (C: the realip-style lookup in
  `ngx_http_modsecurity_get_module_ctx`).
- **Lifetimes**: a Rust `Transaction` borrows its `ModSecurity` and
  `Rules`; they live in the configuration pool, which outlives every
  request of the cycle, so the borrow is extended to `'static` in
  `Ctx::new` (documented `SAFETY` there) — the same contract the C module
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
- **The `Content-Length` of an empty response.** *C module:*
  `Content-Length` is given to ModSecurity only when nginx's length of the
  body is above 0, so an empty response has none for the rules, though the
  client gets `Content-Length: 0`. *Port:* it is given whenever nginx
  knows the length, 0 included; a 204 response has none, as nginx removes
  it there. Checked by `test/nginx/smoke.sh` ("phase 3 sees the
  Content-Length of an empty response").
- **No `Connection` header for an HTTP/2 or HTTP/3 response.** *C module:*
  `Connection: keep-alive` or `close` (and `Keep-Alive`) is given to
  ModSecurity for every response, from the request's keepalive flag.
  *Port:* `Connection`, `Keep-Alive` and `Transfer-Encoding` are given for
  an HTTP/1.x response only: HTTP/2 and HTTP/3 have no such fields and
  nginx writes none. Checked by `test/nginx/smoke.sh` ("phase 3 sees no
  Connection header in an HTTP/2 response"). HTTP/3 not run: the nginx
  used for the tests is built without it.
- **`Transfer-Encoding` and `Connection` as nginx will send them.** *C
  module:* both are taken from `r->chunked` and `r->keepalive` in the
  header filter, which runs before `ngx_http_chunked_header_filter` sets
  them: the rules never see `Transfer-Encoding: chunked`, and see
  `Connection: keep-alive` for a response of unknown length to an HTTP/1.0
  client, which nginx ends by closing the connection. *Port:* the decision
  of the chunked filter and of `ngx_http_header_filter` is reproduced
  (`Request::http1_framing`): a response with a body of unknown length, or
  with trailers, is chunked (and has no `Content-Length`) for an HTTP/1.1
  request with `chunked_transfer_encoding` on, and otherwise closes the
  connection; no keep-alive while nginx shuts down. Not known there: a
  filter that runs after the connector's and removes the length (gzip,
  when it compresses the response); the rules then see the
  `Content-Length` of the uncompressed body and no `Transfer-Encoding`.
  Checked by `test/nginx/smoke.sh` ("phase 3 sees the Transfer-Encoding of
  a response of unknown length", "phase 3 sees Connection: close for a
  response of unknown length to HTTP/1.0").
- **The `Location` the client gets.** *C module:* a `Location` that starts
  with `/` (nginx's own redirects, such as a directory without its slash)
  is given to ModSecurity as it is, though nginx's header filter sends an
  absolute URL. *Port:* the rules see the URL nginx will write: the scheme
  of the connection, the `server_name` with `server_name_in_redirect` or
  else the host of the request or the local address, and the port with
  `port_in_redirect` unless it is the default one; the relative value with
  `absolute_redirect off`. Checked by `test/nginx/smoke.sh` ("phase 3 sees
  the absolute Location nginx sends", "phase 3 sees the Location with the
  server's name and no port", "phase 3 sees the relative Location with
  absolute_redirect off", "phase 3 sees the absolute Location of an HTTP/2
  response"). Not run: a TLS connection (`https`, default port 443).
- **A `nolog` rule that interrupts writes no error log line.** *C module:*
  the log text of every intervention goes to the nginx error log. *Port:*
  an intervention whose log text is empty does not: the engine hands that
  out for a rule with `nolog` (the server log and the audit log are two
  switches; see the engine's `MIGRATION.md`). Checked by
  `test/nginx/smoke.sh` ("a deny with nolog writes no error log line").
- **Subrequests are not the client's request.** *C module:* the header
  and body filters of a subrequest (`auth_request`, SSI) find the main
  request's transaction, so an `auth_request` answering 204 runs phase 3
  of the client's request with status 204. *Here:* a subrequest has no
  context and its response passes untouched; SSI and `add_*_body` content
  still reaches phase 4 through the postpone filter. *Why:* the
  transaction describes the client's request and response. Regression
  test: `test/nginx/smoke.sh` "a 204 auth_request subrequest is not the
  response's status".
- **The default Server header has no NUL byte.** *C module:* the
  connector passes `sizeof("nginx")` bytes, so RESPONSE_HEADERS:Server is
  "nginx\0" (or "nginx/1.x.y\0"). *Here:* "nginx", the value the client
  receives. *Why:* `@streq nginx` must match what is sent. Regression
  test: `test/nginx/smoke.sh` "phase 3 sees the Server header without a
  NUL byte".

- **`modsecurity_transaction_id` gives the id without a NUL byte.** The C
  module compiles the value with a terminating NUL, for the C string it
  hands to libmodsecurity; the first versions of this port kept that, and
  the NUL, counted in the value's length, ended every id (`unique_id
  "host1-...\x00"` in the error log, a raw NUL in the audit log). The id
  is now nginx's value, as the C module's is. Checked by
  `test/nginx/smoke.sh` ("the transaction id is nginx's value").
- **The persistent collections are in shared memory
  (`modsecurity_collections_zone <size> | off`, not in the C module).** *C
  module* (and this one until 2026-12-31): the collections are where the
  library was built to put them: in the memory of each worker, so that a
  limit counts per worker, or in an LMDB file, whose writers wait for each
  other. *Here:* in a shared memory zone of nginx, 32 MB without a
  directive; `off` is the file as before. Through nginx, a rule that counts
  each request (`initcol`, `setvar`, `expirevar`; 4 workers, 50,000
  clients): 35,000 requests a second with the file, 247,000 to 286,000 with
  the zone, 295,000 to 308,000 without the rule. *What it changes:* a
  restart of nginx starts the collections anew (a reload keeps them); a
  zone that is full drops the records used least recently, where the file
  stored nothing more; two servers do not share a zone; `SecDataDir` is not
  used. *Why:* approved by the owner (2026-12-31): the file could be
  damaged, fill a disk or not be writable, for counters that a restart may
  forget. Regression tests: `backend::shared_memory::tests`
  (modsecurity-collections), `test/nginx/faults.sh`.
- **`modsecurity_tx_var <key> <value>` (not in the C module).** It sets
  `TX:<key>` to the value (a complex value: it may hold nginx variables)
  before the rules of phase 1 run, through `Transaction::set_tx_var`, as a
  `setvar:tx.<key>=<value>` would. An empty value leaves the variable
  unset. A level with its own directives replaces the inherited ones
  (nginx's array semantics). The variable holds exactly nginx's value.
  Checked by
  `test/nginx/smoke.sh` (the `tx var` checks).
- **`$modsecurity_intervention`, `$modsecurity_deny` and
  `$modsecurity_triggered_rules` (not in the C module).** Variables for
  `log_format` and the rest of nginx: whether ModSecurity handed out a
  disruptive intervention, whether one was not a redirect, and the ids of
  the rules whose matches the transaction keeps (`Transaction::rule_messages`:
  the logged ones), each once, or `-`. A request without a context
  (`modsecurity off`, a subrequest) has `0`, `0`, `-`. The complex values of
  `modsecurity_transaction_id` and `modsecurity_tx_var` are evaluated before
  the context is made, so that no variable handler reads the context while
  the access handler changes it. Checked by `test/nginx/smoke.sh` (the
  `variables` checks).
- **`$modsecurity_triggered_tags` (not in the C module).** The tags of the
  same messages (`RuleMessage::tags`, macros expanded), each once, in the
  order they first come, separated by commas, or `-`; an empty tag is left
  out. Checked by `test/nginx/smoke.sh` (the `variables` checks: a tag of
  a `nolog` rule is not listed, a tag two rules share and the tags of a
  `multiMatch` rule come once, a tag's macro is expanded).
- **`$modsecurity_tx_<name>` (not in the C module).** A prefix variable:
  the value of `TX:<name>` so far (`Transaction::tx_var`; names ignore
  case), not found (`-` in a log) when it is not set or the request has no
  context. For a score the rules compute (a bot score, CRS's anomaly
  score) in the access log. Checked by `test/nginx/smoke.sh` (the
  `variables` checks: a key set with another case, a value set before a
  deny that is still there after the `error_page` redirect, `-` when it is
  not set).
- **`$modsecurity_time` (not in the C module).** The time the module spent
  on the request so far, in seconds with six decimals, not found (`-` in a
  log) when the request has no context. The module measures each piece of
  its work with the transaction (`Ctx::timed`: the access handler before
  and after the body is read, the header filter, the body filter) and adds
  them up, so the time nginx reads the body or waits for the backend is
  not in it. A request inspected again after an internal redirect keeps
  the time of its first transaction. nginx writes its access log before
  this module's log handler, so phase 5 and the audit log are not in the
  value a log has. Checked by `test/nginx/bypass.sh` (the
  `$modsecurity_time` checks: a short time for an inspected request, the
  three seconds a held response waits for its backend are not in it, `-`
  for `modsecurity off`).
- **`modsecurity_challenge_provider`, `modsecurity_challenge_verify`,
  `$modsecurity_challenge_provider` and `$modsecurity_challenge_site_key`
  (not in the C module).** A challenge provider (Turnstile, hCaptcha,
  reCAPTCHA v2) for the challenge page of `rules/challenge.conf`
  (docs/challenge.md): the verify handler reads the widget's answer,
  checks the page's token (`Transaction::verify_challenge_token`), asks
  the provider in a thread of nginx's thread pool (the request is
  `blocked` meanwhile, as nginx's own thread tasks keep it) and sets the
  pass (`Transaction::issue_challenge_pass`). Checked by
  `test/nginx/challenge-provider.sh`: the directive's errors, the page,
  the pass, each refusal, `on_error`, a worker that serves other requests
  during the call, and a client that leaves during it.

- **A response denied in phase 3 says `Connection: close`.** *C:* the 403
  (or redirect) that replaces the response is sent with `Connection:
  keep-alive` on a connection nginx then closes: nginx never keeps the
  connection of a response a filter made (`r->filter_finalize`). A client
  that reuses the connection, or a pipelined request already on it, gets no
  answer. *Here:* keep-alive is turned off for the request before the
  response is made, so an HTTP/1.x response says `Connection: close`
  (HTTP/2 and HTTP/3 are not affected: the stream ends, the connection
  stays). Found by `test/nginx/stress.sh` (kept and pipelined connections:
  156 of 254 probes failed); checked by `test/nginx/smoke.sh` ("a phase 3
  deny says Connection: close").
- **A phase 4 deny writes no alert.** *C:* when the rules of phase 4 deny a
  response whose head is out, the body filter asks nginx for an error
  response (`ngx_http_filter_finalize_request`), which nginx cannot send
  and reports as `[alert] ... header already sent`, once per denied
  response. *Here:* the body filter returns `NGX_ERROR`, which ends the
  request and closes the connection, as before, without the alert; the
  deny itself is in the error log and the audit log. What the client gets
  is unchanged (see "Gaps"). Checked by `test/nginx/smoke.sh` ("no alert
  and no worker crash in the error log").

- **The rules see the `:authority` of an HTTP/3 request as its `Host`
  header.** *C module (and here until now):* an HTTP/3 client sends
  `:authority` where HTTP/1.1 has `Host`, and nginx keeps it apart from
  the list of headers (for HTTP/2 it adds a `Host` header to the list
  itself). The rules saw no `Host` header: `&REQUEST_HEADERS:Host` was 0
  and `SERVER_NAME` empty, so a rule on a missing `Host` (CRS 920280)
  matched every HTTP/3 request and a rule on its value none. *Here:* an
  HTTP/3 request without a `Host` header gives the transaction
  `Host: <:authority as sent>` before its other headers. A request that
  has a `Host` header is unchanged, and so are HTTP/1.x and HTTP/2
  (an HTTP/1.0 request without `Host` is still without one). Upstream
  issue ModSecurity-nginx #401. Checked by `test/nginx/http3.sh` ("what
  the rules see", "the rules see the :authority as the Host header").

- **`SERVER_NAME` is the host nginx serves.** *C module (and here until
  now):* `SERVER_NAME` came from the `Host` header. For a request line
  with an absolute URI (`GET http://admin.test/ HTTP/1.1`) nginx takes
  the host of the request line and ignores the header (RFC 9112, section
  3.2.2): with `Host: public.test`, the server of `admin.test` answered
  and the rules saw `SERVER_NAME` `public.test`. A rule that denies by
  the name of the server was passed that way. *Here:* `SERVER_NAME` is
  the host nginx chose the server by (`$host`, when the request names
  one). `REQUEST_HEADERS:Host` is still the header as sent. Checked by
  `test/nginx/bypass.sh` ("absolute URI, another Host header").

- **The page of an intervention of phase 3 is not inspected
  (2026-12-18).** *Before (the C module was not tried for it):* an
  intervention of phases 1 and 2 ends the inspection, and the page nginx answers with (its own,
  or the `error_page` of the site) is not given to the rules. After one
  of phase 3 it was: the body filter took the page for the body of the
  response the transaction had seen the head of, the rules of phase 4
  ran on it, and the audit log had it as the response body. A rule of
  phase 4 that denies what the page says (an `error_page 403` of the
  site with a text an outbound rule matches) closed the connection, and
  the client got no answer at all. *Now:* as after phases 1 and 2. The
  request is denied either way; what changes is that the rules of phase
  4 do not see the page, and the audit log has no response body for the
  transaction. Tests: "deny-page: the page of an intervention of phase
  1 / phase 3 is not inspected".

- **`$modsecurity_deny` is 1 for a redirect that could not be sent
  (2026-12-18).** *Before:* the variable said what the rule asked for: a
  `redirect` whose URL has a CR or LF in it is refused and the request
  answered 500, with `$modsecurity_deny` 0. *Now:* the variables say how
  the intervention ended the request (`context::Ended`): 1. (A `deny`
  with `status:200` is a 403 in the engine, and both variables are 1 for
  it, as before.) Tests: `test/nginx/smoke.sh`, "variables: crlf",
  "variables: deny200".

C behaviour kept on purpose: the location merge appends the parent's rules
after the child's (`msc_rules_merge(child, parent)`), and `Content-Length`
is not cleared (commented out in C).

### Ways around that are closed (2026-12-11)

Found by `test/nginx/bypass.sh`, which sends requests the rules deny by
each way nginx has to route a request, and takes responses they deny by
each way it has to build one. The C module (1.0.4 and its master of
2026-12-10) has the three of them.

- **An intervention is applied while nginx serves an `error_page`.**
  *C module, and before:* with `r->error_page` set, the request phases
  and the response headers phase ran, their intervention was logged, and
  the request went on. That is the case of the page of an error nginx
  answers with before the access phase (a `return 404`),
  or in a location with `modsecurity off`: with `error_page 404 =
  /app$uri$is_args$args`, a request the rules of `/app` deny reached its
  backend, and a response they deny reached the client. *Now:* the
  intervention ends the request, with nginx's own page for its status
  (nginx does not look for a second `error_page`). The page of an
  intervention itself is served as before: its transaction is not asked
  again. *Why the exception was there:* before the context of a request
  survived an internal redirect, the page of a deny was denied again.
- **A response body the rules inspect is sent whole, whatever `Range`
  the client asks for.** *C module, and before:* nginx cuts the ranges
  out of a file or a cached response before the body filter of this
  module, so the rules of phase 4 saw the bytes the client chose: a text
  they refuse passed in two ranges of one request (`Range:
  bytes=0-20,21-80`, a `206` with nginx's part headers in the middle of
  the text), or in two requests. *Now:* for a response whose body the
  transaction inspects (`SecResponseBodyAccess On` and a content type of
  `SecResponseBodyMimeType`), the header filter clears `r->allow_ranges`:
  the client gets the whole body with status 200, and no `Accept-Ranges`.
  Responses that are not inspected keep their ranges. A range a backend
  cuts itself (a proxied `206`) is as before: the rules see what the
  backend sent. New in the engine for this:
  `Transaction::response_body_is_inspected`.
- **A request ModSecurity disrupted does not go to the location of
  `post_action`.** *C module, and before:* after the 403, nginx sent the
  request again to that location, and its backend got the headers and
  the body the rules refused. *Now:* the access handler answers 403 there
  too (nginx writes nothing: the response is over). Requests that were
  not disrupted go there as before.

### What the C module does that this one does not (1.0.6)

The checks of the C module's releases are in `CHANGELOG.md` ("Fixes from
upstream"); these are what was left out, or is left to the owner
(`REVIEW.md`).

- **A request line nginx does not take** (HTTP/1.x: 400, 414, 505) is
  answered 500 where its `error_page` is in a location with ModSecurity:
  there is no URI to give the rules. The C module 1.0.5 runs the rules
  on such a request and does not apply what they say; here it is not
  served.
- **`103 Early Hints`.** With nginx's `early_hints` directive (1.29.0
  and later) the headers of a 103 that a backend sends go to the client
  before the final response, past the rules and the audit log: nginx
  has a filter chain of its own for them, which this module is not in.
  The C module 1.0.5 drops the 103 unless its new directive
  `modsecurity_early_hints pass` says otherwise. A new directive needs
  the owner's approval; until then, do not set `early_hints` where the
  backend is not trusted with response headers.
- **A response the backend compressed** (`Content-Encoding: gzip`, `br`,
  ...) is given to the rules as it is, compressed: a rule on
  `RESPONSE_BODY` does not match its text. The C module 1.0.5 does not
  pass such a body to the library at all, and says so in its README.
  Both leave the text unseen; `proxy_set_header Accept-Encoding "";` in
  the locations that are inspected keeps the backend from compressing.
- **A named location that serves the page of a deny gets the denied
  request** (NGX-106-1, the rest of GHSA-9mwg-4g8r-7jrf). With
  `error_page 403 = @app` and `proxy_pass` in `@app`, nginx sends the
  request there as it is, and a response denied in phase 3 is fetched
  again and sent. 1.0.6 ends such a request again with nginx's own page,
  unless the named location has `modsecurity off`: a page of the site's
  own in a named location is then no longer shown. That takes away
  something sites use, so it waits for the owner. The body of the
  request no longer goes there, as in 1.0.6. Tests: "ep403-named: ..."
  (4 cases, listed as known to fail).
- **A `post_action` or named location where `modsecurity off` is
  inherited** (NGX-106-2). 1.0.6 ends a denied request there too, and
  lets only a `modsecurity off` written in the location itself opt out.
  This module does nothing where ModSecurity is off, inherited or not.
  Test: "paoff: ..." (listed as known to fail).
- **The module's own 500s from a filter** (a file buffer in a response
  that is held, a panic) do not end the transaction, and **a cacheable
  response refused in the middle of its body** is still written to the
  cache (NGX-106-3, NGX-106-4). Neither was tried.

### A response whose body the rules inspect is held until they have (2026-12-11)

*C module, and before:* the response body was passed on as it arrived,
so the rules of phase 4 ran when the head and all but the last piece of
the body were with the client. A `deny` of phase 4 blocked only a
response that came to the filter in one call; any proxied response over
HTTP/2, the first response of a cached URL, a response with
`proxy_buffering off` and any response over a few kilobytes reached the
client whole with status 200, the refused text included, with the deny
in the logs (`test/nginx/bypass.sh`, six forms).

*Now:* for a response whose body the transaction inspects
(`SecResponseBodyAccess On` and a content type of
`SecResponseBodyMimeType`), the header filter does not pass the head on,
and the body filter keeps the body (`context::Response::Holding`). When
the response body phase has run, the head and the body go to the next
filters as they
were, or the intervention is the response: a 403 (or the status or the
redirect of the rule) with nginx's page or the `error_page` of the
location, and nothing of what was held. No directive: it follows what
the rules are configured to inspect.

- **When the phase runs.** At the end of the body, or when ModSecurity
  has all it takes of it: with `SecResponseBodyLimitAction
  ProcessPartial`, phase 4 runs when `SecResponseBodyLimit` is reached
  (before: at the end of the body), and the rest is passed on as it
  comes. With `Reject`, a body over the limit is refused with the status
  of the engine's intervention and none of the body (before: the client
  had the body up to the limit).
- **A `Reject` that only detects ends the hold at the limit too
  (2026-12-18).** *Before (from 2026-12-11):* with `SecRuleEngine
  DetectionOnly` and `Reject` (which is also the action when none is
  set), a body over the limit is not rejected, the engine keeps it up to
  the limit, and the connector went on holding: the whole response was
  copied to memory and the client got its first byte when the backend
  had sent the last, whatever the length (a download of gigabytes, a
  stream without an end). The same with `SecRuleEngine Off`, where no
  rule runs at all. *Now:* the hold ends when the transaction takes no
  more of the body (`Transaction::response_body_limit_reached`): phase 4
  runs on the part that was kept, as with `ProcessPartial`, and the rest
  passes as it comes. With the rule engine off the response is not held
  and keeps its ranges (`Transaction::response_body_is_inspected` is
  false). The rules see the same bytes as before; those of phase 4 run
  at the limit and no longer at the end of the body. Tests:
  `test/nginx/bypass.sh` ("limit, DetectionOnly: ...", "rule engine off:
  the response is not held"),
  `transaction::response::tests::what_a_server_holds_a_response_for`.
- **What it costs.** A copy of the body in memory, at most
  `SecResponseBodyLimit` (512 KB by default; `SecResponseBodyLimit 0` is
  no limit, for the hold as for the engine) and one buffer for each
  response that is held, and the client gets its first byte when the
  rules have seen the last one. `test/benchmark/run_nginx.sh` (CRS PL1,
  a page of 600 bytes that is held, 5 rounds interleaved with the commit
  before): 9,233 → 9,200 requests a second for the GET, p50 3.20 ms for
  both; the two other scenarios within 1%.
- **What is not held.** A response whose body is not inspected
  (`SecResponseBodyAccess Off`, another content type) and one without a
  body (`HEAD`, 204, 304) pass as before. A content type that is a
  stream without an end (`text/event-stream`) must not be listed in
  `SecResponseBodyMimeType`: it would be held until the limit.
- **Only a body the rules inspect is read into memory (2026-12-18).**
  *C module, and before:* the header filter set `filter_need_in_memory`
  for every response of a request with a transaction, so nginx read each
  file into buffers and none went out by `sendfile`, also where no rule
  would see the body (a download, an image, everything with
  `SecResponseBodyAccess Off`). *Now:* only for a response whose body
  the transaction inspects, with the flag the filters of nginx use for
  it (`main_filter_need_in_memory`, as gzip), which the subrequests made
  later take over: a file an SSI page includes is part of that page's
  body. A response that is held and gets a buffer that is a file not in
  memory all the same (a filter that makes one) is not sent: 500, and a
  line in the error log. (Before, such a buffer was dropped from the
  body without a word.) `test/benchmark/run_nginx.sh`, scenario `file`
  (a 1 MB file of `application/octet-stream` with `sendfile on`, CRS
  PL1, 5 rounds interleaved): 5,930 → 6,733 requests a second, p50 4.80
  → 2.58 ms (nginx without the module: 7,057). Tests: "static-sendfile,
  a file that is not inspected: comes whole", "ssi-page, a file sent by
  sendfile that the page includes: refused body".
- **A response that does not end.** When the backend leaves before the
  end of the body, the client gets nothing of what was held and nginx
  closes the connection (before: what had arrived).
- **HTTP/3.** The client gets the 403 and its page, and nginx then
  resets the stream: `ngx_http_finalize_request` sets the connection in
  error for a request a filter ended after the upstream response was
  read whole. Over HTTP/1.x the connection is closed after the 403, as
  after an intervention of phase 3.

Checked by `test/nginx/bypass.sh` (the six forms give 403; "held, ..."
and "limit, ..."), `test/nginx/smoke.sh` and `test/nginx/http3.sh`.

## Verification

- OWASP CRS v4.25.3 (LTS) regression suite (go-ftw 2.1.0, the
  configuration and the nginx-overrides of CRS's own `modsec3-nginx` CI
  service, but for rule 980170, see `test/crs/run.sh`): 5171/5171 pass
  through nginx 1.30.9 with this module.
- OWASP CRS v4.8.0 regression suite (go-ftw 1.0.3, nginx-overrides, the
  configuration of CRS's own `modsec3-nginx` CI service): 3876/3876 pass
  through nginx 1.28.0 with this module, as with the C module. The
  ModSecurity log lines of a full run are identical to those of the C
  module on the same library (27,231 lines; the only differences seen came
  from the test backend occasionally resetting connections on large request
  bodies, which happens with either module).
- nginx 1.30 (the stable branch since; 1.30.9 is the default of
  `test/nginx/build.sh` and of the Docker image): the same suite passes,
  3876/3876, and so does `test/nginx/smoke.sh`, with the module built
  against 1.30.8 and against 1.30.9; built against 1.28.0, it still passes
  both on 1.30.8. Two things were needed:
  - `nginx-sys` built with bindgen 0.73 (`nginx-sys/PATCHED.md`). With
    the published crate (bindgen 0.72), the flags of `ngx_http_request_t`
    from `uri_changes` on are 2 bits off on nginx 1.29.3 and later, and
    the connector read and set the wrong ones: 4 smoke checks and 2 CRS
    tests failed.
  - For CRS test 920100-4 (a `CONNECT`), `test/crs/run.sh` expects 405
    from nginx 1.29.3 on, where CRS's overrides expect 400: nginx now
    parses the method and refuses it unless a module allows it. Both
    answers come before the access phase, without ModSecurity.

  Also from nginx 1.30: the chunked filter no longer chunks a successful
  `CONNECT` (a tunnel), and `Request::http1_framing` follows it.
- `test/nginx/bypass.sh`: 237 checks (186 on 2026-12-11; the cases of
  the advisories of 1.0.5 since: a body nginx gives up on or refuses, a
  body it read for another location, a location with rules of its own
  behind an internal redirect, HTTP/2 without a pseudo-header, a page
  for the status of an intervention, a response the backend cut short). A request the rules deny (by a
  query argument, a header, its body) gets 403 and never reaches the
  backend through `satisfy any`, `auth_request`, `try_files`,
  `error_page`, `rewrite`, `mirror`, an `if`, `proxy_request_buffering
  off`, `post_action`, `X-Accel-Redirect`, `limit_req`, the cache, a
  nested or regex location, another module's access handler; with each
  method, HTTP/1.0, 0.9 and 2, an absolute URI, a path nginx normalizes,
  a chunked body, a body in a file or in two packets, `Expect:
  100-continue`, a WebSocket handshake, pipelined. A response they deny
  (by a header, by its body) does not reach the client from the proxy,
  `X-Accel-Redirect`, an SSI or `add_after_body` subrequest, an error
  page, gzip, `sub_filter`, the cache, a file (plain, `sendfile`, a
  thread pool), a range, HTTP/2; a response that is held comes whole and
  unchanged, or not at all. The three checks that fail are listed in
  `bypass.py` with where they are recorded (the `return` directive), and
  fail the run once they pass.
  Passes on nginx 1.30.9, also under valgrind (no error).
- `test/nginx/stress.sh`: concurrent clients with exact expectations for
  every kind of request the configuration has (the four phases, bodies of
  0 to 900,000 bytes forwarded whole, uploads, kept and pipelined
  connections, `Expect: 100-continue`, subrequests, error pages, internal
  redirects, the cache, TLS and HTTP/2), next to clients that break the
  protocol or leave half way, then the same while nginx reloads. Passes on
  nginx 1.28.0 and 1.30.9, about 7,000 requests in 30 seconds; under
  valgrind (`VALGRIND=1`) there is no memory error and no leak that grows.
- `test/nginx/http3.sh`: the same over HTTP/3, with a client written
  with aioquic: what the rules see of the request, an intervention in
  each phase, bodies with and without a length, 60 streams at once,
  streams and connections given up half way. Passes on nginx 1.30.9.
- `cargo clippy --all-targets` and `cargo fmt --check` are clean.

## Gaps

- **A phase 4 deny of a response whose body is not inspected cuts the
  connection.** Such a response is not held, so its head is out when
  phase 4 runs: a rule of that phase that denies on something else than
  the body (a response header, a `TX` variable) ends the response without
  a status of its own. A rule that does not read the body belongs in
  phase 3.
- **A location that answers with `return` is not inspected:** nginx
  answers in the rewrite phase, before this module's handler.

- The C module's own nginx-tests suite (`tests/*.t`, Test::Nginx) has not
  been run against this module yet (see README for how to run it).
