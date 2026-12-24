# Changelog

Changes to the public Rust API of the `modsecurity` crate (the types
re-exported at its root, `inspection` and `middleware`), newest first.
The C API and the nginx directives do not change without the owner's
approval; the changes to what the engine does are in `MIGRATION.md`.

## Rust API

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
