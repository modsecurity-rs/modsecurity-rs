# Changelog

Two lists, newest first: the fixes taken from libmodsecurity's releases,
and the changes to the public Rust API of the `modsecurity` crate (the
types re-exported at its root, `inspection` and `middleware`). The C API
and the nginx directives do not change without the owner's approval;
where the engine does otherwise than libmodsecurity is in `MIGRATION.md`.

## Fixes from upstream

What the checks of the releases of libmodsecurity and of
ModSecurity-nginx changed here (`UPSTREAM.md` says how far each was
read). Each fix behaves as the release named; the lines in bold change
what a deployment sees. Where this engine still does otherwise,
`MIGRATION.md` (and `connectors/nginx/MIGRATION.md`) says so.

### ModSecurity-nginx 1.0.6 (2026-12-21; taken 2026-12-22)

- **GHSA-9f3j-c4wv-h6jg**: nothing is sent after the end of a response. A
  412 or the page of an intervention of phase 3 that could not be written
  at once let the body of the response it replaced follow it.
- The numbered captures of a location (`$1`) are kept while the module
  reads `modsecurity_transaction_id` and `modsecurity_tx_var`.
- A `post_action` pass has the HTTP version of the request, not
  HTTP/0.9 (CRS 920430 denied every such pass).
- **GHSA-9mwg-4g8r-7jrf**, in part: a deny ends a `post_action` pass in
  every phase and under `satisfy any`, and the page of an intervention
  (`error_page 403 /page` passed to a backend) is not given the body of
  the request.
- The target of a request line without a path (`GET http://host?a=b`) is
  `/?a=b` for the rules, what nginx serves.

### ModSecurity-nginx 1.0.5 (2026-12-14; taken 2026-12-15)

- A request whose body nginx refuses while it reads it (over
  `client_max_body_size`) is freed; it held its connection until the
  worker left.
- A request body in a file is read through nginx's descriptor; one that
  cannot be read is a 500. It was opened again by its name, and a body
  that could not be opened was not inspected.
- A body nginx gives up on is inspected where the request goes on
  (`error_page`, `post_action`), and one nginx refused before the access
  phase is not read on its error page.
- **A request is inspected with the rules of the location that serves
  it**: after an internal redirect to a location with rules of its own, a
  new transaction starts. **A counter in a persistent collection counts
  such a request twice, the audit log has a record of each, and the
  exclusions of the first location do not hold in the second.**
- A response that is cut short has its response body phase.

### ModSecurity-nginx master after 1.0.4 (up to 2026-12-10)

- An intervention is applied under `satisfy any` (#410), and the request
  is inspected when another module ends the access phase first (#442).
- A redirect of phase 3 keeps its `Location`, and a redirect URL with CR
  or LF is a 500 (#385).
- The output of a subrequest is kept in memory (#394).
- What the rules see of the response headers: no deleted header, the
  headers of a proxied response once (#416, #414).
- Nothing is appended after the last buffer of the response (#386).
- **`modsecurity_transaction_id` takes one argument** (#414): a second one
  is refused when the configuration is read.

### libmodsecurity 3.0.19 (2026-12-21; taken 2026-12-22)

Its 45 advisories. Those this engine did not have are in `UPSTREAM.md`.

- Transformations:
  - **GHSA-wwwj-74pc-mqg6**, `t:base64DecodeExt`: a `=` inside the value
    emptied the result. The digits of both alphabets are decoded as one
    stream, and every other byte is skipped.
  - **GHSA-6g2j-2436-v8x8**, `t:base64Decode`: the value was decoded up to
    its first NUL byte, and only when it was strict base64. The digits of
    the whole value are decoded, and every other byte is skipped. **A
    value that is not base64 is decoded too** (`attack` gives four bytes).
  - **GHSA-r2fc-q8vq-3p5r**, `t:cssDecode`: CR, CR LF and FF are newlines,
    as LF is.
  - **GHSA-v36c-6mp3-f3p9**, `t:removeComments`: a `--` or `#` comment ends
    at the line feed; it cut the rest of the value.
  - **GHSA-rc8j-45h6-f49q**, `t:sqlHexDecode`: a literal with an odd number
    of digits has an implied leading zero.
  - **GHSA-47mw-9m43-92jv**, `t:utf8toUnicode`: an overlong sequence or a
    surrogate is its `%uXXXX` only; a sequence beyond U+10FFFF is left as
    it is.
  - **GHSA-xxww-r6jm-qh9p**, `t:htmlEntityDecode`: `&lt`, `&gt`, `&amp`,
    `&quot`, `&nbsp` and `&shy` end at their name (`&ltimg` is `<img`).
- Configuration and rules:
  - **GHSA-2939-fr28-hww6**: blanks after the `!` of an operator are
    skipped; with one blank, the rest was a regular expression. **A rule
    written that way now means what it says.**
  - **GHSA-3qj7-7m5f-hp4v**: a regular expression of a target may hold `=`,
    a quoted one ends at its first quote, and a key that starts with a
    quote and is neither a quoted key nor a quoted expression fails the
    load.
  - **GHSA-2qcj-gv95-j6mv**: `SecArgumentSeparator` takes one character,
    quoted or not, and anything else fails the load; text after it was
    ignored.
  - **GHSA-h297-22wh-624q**: a pending `skipAfter` ends with the phase of
    its rule.
  - **GHSA-wmv5-gp2j-p998**: a `multiMatch` rule keeps and logs at most 100
    messages in a transaction.
  - **GHSA-rhq8-q449-6r57**: a configuration loaded in pieces takes the
    settings of the last piece; **`SecRuleEngine On` in a later file now
    wins over `DetectionOnly` in an earlier one**. A piece that is
    refused changes nothing.
- Operators and Lua:
  - **GHSA-925v-h679-9fj7**: an `@inspectFile` approver that gives no
    verdict (cannot start, prints nothing) is a match; the first byte it
    prints is the verdict. **An approver that is down now blocks uploads
    under a `deny` rule.**
  - **GHSA-vfrh-2w66-6rp2**: a value with a NUL byte matches `@inspectFile`
    without running the approver.
  - **GHSA-g2cc-j69w-g935**: a failed search of `@verifyCC`, `@verifyCPF`,
    `@verifySSN` or `@verifySVNR` is neither a match nor a mismatch, and
    the last three verify the capture groups of a match too.
  - **GHSA-8xhq-p394-q6fp**: Lua `m.getvar()` of a variable without a value
    returns nil.
  - **GHSA-6xv7-6fhc-jqxq**: Lua `m.setvar()` stores a value with a NUL
    byte whole, refuses a name with one, and a returned string that starts
    with a NUL byte is a match.
- Logs: **GHSA-gp35-rwgg-2p8w**: a wait for the lock of a shared log file
  that a signal interrupts is started again.
- The request line and headers:
  - **GHSA-jc9j-wm7g-6mf3**: the spaces and tabs around a request header
    value are left out. **A rule that looked for them no longer finds
    them** (CRS 920470 on a leading tab).
  - **GHSA-3whg-22vv-595h**: `SERVER_NAME` is the host without its port, in
    lower case, without a dot at its end; an IPv6 literal is whole. **A
    rule comparing it with upper-case letters no longer matches.**
  - **GHSA-g6w5-g5v7-94m5**: a cookie with an empty name is kept.
  - **GHSA-p9mv-4x95-hm55**: `REQUEST_URI`, `REQUEST_FILENAME`, `PATH_INFO`
    and `REQUEST_BASENAME` are of the origin form of the target (`GET
    http://host/admin` has `/admin`). **A rule that looked for the scheme
    or the host in them no longer finds them.**
  - **GHSA-7fm7-grqq-f9x2**: `FULL_REQUEST` starts with the request line,
    and without access to the body it has everything else. **
    `FULL_REQUEST_LENGTH` is larger for every request.**
- XML bodies:
  - **GHSA-4mh4-w2xj-wwww, GHSA-g946-5f24-9jg5, GHSA-2x73-pmqm-jpgv**: a
    document type declaration with an internal subset is a body error.
  - **GHSA-hjm5-7qww-m57w**: with `SecParseXmlIntoArgs On` or `OnlyArgs`,
    an entity reference that cannot be resolved is a body error.
  - **GHSA-4678-fgqf-c58f**: with `SecParseXmlIntoArgs`, attributes,
    namespace declarations and the text next to child elements are
    arguments (`xml.a.@name`). **Such bodies give more arguments.**
  - **GHSA-x7fw-2fmw-2rgh**: a version other than 1.0 is a body error.
  - **GHSA-82g5-vc3j-xfr5**: an encoding that does not keep ASCII is a body
    error.
- JSON and XML bodies: **GHSA-96jg-6hw7-88gr**: the names and values of the
  arguments of one body may take 8 times the body, or 64 KiB below 8 KiB;
  past that the body is in error. This engine had its own, larger
  allowance for the names. **Some bodies that were accepted set
  `REQBODY_ERROR` now** (a long array of short numbers several arrays
  deep).
- Multipart bodies (most set `MULTIPART_STRICT_ERROR`, which rule 200003
  of `modsecurity.conf-recommended` answers with a 400):
  - **GHSA-6vc5-6jv2-23c5**: a part with `filename*` and no `filename` is
    a form field, and invalid.
  - **GHSA-2c7f-4p3h-5444, GHSA-qgrh-jpmm-4gjv**: both names of a part with
    `filename` and `filename*` are reported, and when they differ
    `TX:MSC_MULTIPART_FILENAME_MISMATCH` is 1 (rule 200005 denies). **.NET
    `HttpClient` uploads with a non-ASCII name set it.**
  - **GHSA-3f8r-632r-7f7r**: the charset of `filename*` must be `utf-8`,
    `iso-8859-1` or `us-ascii`.
  - **GHSA-9mcv-6mfg-5rh7**: the language of `filename*` is a language tag
    or nothing.
  - **GHSA-f2wv-xwh6-49f2**: a part whose Content-Type is multipart is
    invalid. **A saved web page (`.mht`) uploaded as a file is refused.**
  - **GHSA-28fm-c3cp-5cjf**: a boundary without quotes may have letters,
    digits, `+`, `_`, `-` and `.` only. **JavaMail's `----=_Part_...`
    boundaries are refused.**
  - **GHSA-7q3j-r64m-8gqp**: every line that starts with `--` and is not
    the boundary counts for `MULTIPART_UNMATCHED_BOUNDARY`, however short.
  - **GHSA-2292-qq94-gv8r**: `--` and the boundary inside a line make the
    part invalid, at any length of the line.
  - **GHSA-mm72-hhwm-8428**: blanks around the `=` of `name`, `filename` or
    `filename*` refuse the header, and other unusual syntax of the
    parameters sets `MULTIPART_INVALID_QUOTING`. **A client that writes
    `name = "a"` or ends the header with `;` is refused.**
  - **GHSA-m5gx-rm2g-vhx4**: an RFC 2047 encoded-word in a quoted `name` is
    invalid quoting.
  - **GHSA-qgf7-g997-9888**: a backslash in a quoted `name` is invalid
    quoting.
  - **GHSA-fh6q-524m-g494**: a CR alone in a part header line makes the
    part invalid.
  - **GHSA-vf75-9r8x-6pq3**: `FILES_TMPNAMES` is keyed by the name of the
    form field. **A selector by the path of the file matches nothing
    now.**
  - **GHSA-44gg-v9jw-j7ch**: form fields count against `SecArgumentsLimit`
    and in `ARGS_COMBINED_SIZE`; a field left out puts the body in error.
  - **GHSA-rhcj-369w-cjx7**: the part names of `MULTIPART_PART_HEADERS`
    count against `SecRequestBodyNoFilesLimit` (1 MiB without it).

### libmodsecurity 3.0.18 (2026-12-14; taken 2026-12-15)

- **GHSA-67wx-88wj-22fj**: a `@rxGlobal` match that `\K` places before
  the start of the search no longer loops; such an `@rx` match is an
  empty match where it ends.
- **GHSA-367x-ppw2-2mrv**: `t:normalisePath` and `t:normalisePathWin` take
  only a segment that is `..` as a back reference (`/etc/passwd..` was
  `/etc`).
- **GHSA-xf4x-wc54-3v5x**: a value with a NUL byte: `@ipMatch` looks up
  what precedes it, and a negated rule matches.
- **GHSA-9346-fcqm-h4vp**: a quote from the request is written `\x22` in
  the fields of a log line.
- **GHSA-q794-hcfq-9599**: a regex exclusion of `SecRuleUpdateTarget*`
  applies to its own collection only.
- **GHSA-chwp-3pfw-qxhq**: the defaults of ModSecurity 2 for the body
  limits (512 KB for a response, 128 MB for a request, `Reject`), and a
  body is kept only when a rule will be given it. **A response over 512
  KB of an inspected type is refused without `SecResponseBodyLimit`.**
- **GHSA-vpmv-338m-22vx**: an empty multipart boundary is an error.
- **GHSA-w9w4-g8f2-6x2w**: a body for the XML processor in a build without
  libxml2 is an error.
- Without an advisory: `MULTIPART_UNMATCHED_BOUNDARY` is 0 for a body
  without a line that looks like a boundary (#2417, #3654); the error
  texts of multipart part headers are in words.

### libmodsecurity `v3/master` after 3.0.17 (up to 2026-12-10)

- A multipart part header that is refused ends the parsing and puts the
  body in error (#3650); more quoting mistakes set
  `MULTIPART_INVALID_QUOTING`; the error of a step is kept to the end of
  the body.
- The reference of a rule message keeps 1024 bytes (#3756).
- Lua `m.setvar` with a value that is not a string or a number logs and
  gives nil (#3732).

## Rust API

- 2026-12-31: `modsecurity-native`: a search of a `Regex` takes `Limits`
  (the match limit, and a `Budget` of time for a number of searches) in the
  place of a match limit; `MatchError::TimeLimit` is new.
  `modsecurity-operators`: `Context::search_limits` replaces
  `pcre_match_limit`.
- 2026-12-31: A configuration in JSON may name its schema (`$schema`), and
  has one, `docs/json-configuration.schema.json`. `modsecurity-seclang`:
  `OperatorName::names` and `takes_parameter`, `TransformationName::names`
  and `variable::ALIASES` are public.
- 2026-12-31: `ModSecurity::keep_collections_in` and `Zone` (feature
  `shared-memory`, off by default): the persistent collections in memory
  that the processes of a server share. `modsecurity-collections`: a
  `Storage` takes a `Key` (a group and a name) and walks a group.
- 2026-12-25: New crate `jwt-verifier`: verifies a JSON Web Token with the
  keys of a JWK set. `modsecurity-seclang` has `Directive::Jwt` and the
  variables `Jwt` and `JwtClaims`; `modsecurity` has the feature `jwt` (on by
  default).
- 2026-12-25: `RulesBuilder::errors` and `take_errors` were
  `parser_error` and `take_parser_error`: they also hold what merging
  and downloading report.
- 2026-12-25: `modsecurity-openapi`: `SpecError` is at the root of the crate
  with the other types; the module `error` is private.
- 2026-12-25: `modsecurity-native`: `libxml2::parse_document` and
  `parse_elements` (with an `ElementHandler`, was `SaxHandler`) are one
  call each, for `PushParser` and `SaxParser` with their `new` and
  `finish`; `libxml2::init` was `init_parser`. `Regex` has `search_first`,
  `search_from` and `search_all` (`search_one_match`, `captures_at`,
  `search_global`). An LMDB `Environment` has `begin_read` and
  `begin_write` for `begin(read_only)`, and a `Txn` `delete` (`del`).
- 2026-12-25: the trait `modsecurity::DebugLog` is `DebugLogOutput`: it is
  where a debug log writes, not one. In `modsecurity-log`, `DebugLog` is
  the log (was `Logger`), with `to` (`custom`) and `merge_unset` (`merge`);
  `SharedFile::append` was `write`.
- 2026-12-25: the macro `modsecurity_log::debug_log!` was `ms_dbg!`.
- 2026-12-25: `modsecurity-seclang`: what a `setvar` does to its variable is
  a `VariableChange` (was `SetVar`, the name of the action). In `setting`,
  the patterns are `Plain`, `Quoted` and `Unseparated` (`Sep`, `SepQuoted`,
  `Direct`) and the classes `LineText` and `QuotedText` (`FreeTextNewLine`,
  `FreeText`). `XmlIntoArgs::in_debug_log` was `name`, which
  `from_name` does not read.
- 2026-12-25: `modsecurity-body`: what is unusual about a multipart body is
  `Parsed::anomalies` (`multipart::Anomalies`), no longer given flag by
  flag. `multipart::Context` has `add_header_text` (with a `HeaderText`)
  and `add_file` (with an `UploadedFile`) for `add`, `set` and
  `set_files_combined_size`; the enums `Entries` and `Flag`, which listed
  ModSecurity's variables, are gone.
- 2026-12-25: `modsecurity-operators`: `Context` has `expand` (was `param`),
  `wants_captures` (`captures`), `record_match` (`offset`),
  `report_invalid_regex` (`regex_compile_error`) and `report_failed_search`
  (`regex_search_error`). `Operator::match_message` was
  `resolve_match_message`, and the function of that name is
  `usual_match_message`; `Param::has_macros` was `contains_macro`. The
  module `libinjection_adapter` is `injection`.
- 2026-12-25: `modsecurity-transformations`: `Buffers` is `Scratch` (it is
  one).
- 2026-12-25: `modsecurity-codec`: `chars` is four modules: `ascii`
  (`is_space`, `is_octal_digit`), `search` (`find`, `find_from`, and
  `first_of` from `find`), `split` (`split_terminator` was `getline_split`,
  `split_at_first` was `ssplit_pair` and lends, `up_to_nul` was `c_str`;
  `split` is gone) and `log_text` (`printable` and `printable_in_quotes`
  were `to_hex_if_needed`, `printable_truncated` was `to_hex_limited`,
  `truncated` was `limit_to`, both with the length last). `cnum` is
  `integer` (`leading_integer` was `atoll`, `leading_integer_in` was
  `strtoll`), `errno` is `io_error`, without `strerror`. `hex` has
  `decode_pair`, `lower_pair` and `upper_pair`; `base64::decode` is
  `decode_strict`; `JsonWriter` has `open_object`, `open_array`,
  `string_member`, `integer_member`, `into_json`.
- 2026-12-25: `modsecurity-collections`: `Collection` is `Storage`, and its
  `set_expiry` (as `Record`'s) takes a `Duration`. `Record::walk` gives the
  names of the values, not their keys in the storage. `use_data_dir` is
  `set_data_dir_once`; `compartment_key` is gone (`Record::key_of`). In
  `backend`: `in_memory::InMemory` (was `InMemoryPerProcess`), and
  `sorted_file` with `FileStorage` and `SortedFile` (was `stored`, with
  `Stored` and `Store`).
- 2026-12-24: `modsecurity-collections` does not name the collections:
  `Persistent` and `Collections` are gone, and `CollectionBinding` is
  `Record`, made with `Record::new` for any storage. The list of them is
  `modsecurity_seclang::values::Persistent` (`ALL`, `from_name`).
- 2026-12-24: `modsecurity-seclang` depends on no other crate of the
  workspace, and `modsecurity-operators` not on it:
  `ActionKind::Transformation` has a `TransformationName`, and
  `modsecurity_operators::instantiate` is gone.
- 2026-12-24: `modsecurity-types` is gone. `VariableValue` and
  `VariableOrigin` are in `modsecurity-variables`, as are the variables of `TX`
  (from `modsecurity-collections`; `select(&Selector, ..)` in place of
  `resolve` and `resolve_names`); `DebugSink` and `ms_dbg!` are the crate
  `modsecurity-debug`. `modsecurity-collections` gives stored keys and
  values: `CollectionBinding::key_of`, `get` and `walk` in place of
  `resolve` and `resolve_names`, and `Collections` has no `tx`.
- 2026-12-24: the values of `modsecurity_types::config`: the persistent
  collections are `modsecurity_seclang::values::Persistent`,
  `SecParseXmlIntoArgs` is `modsecurity_seclang::values::XmlIntoArgs`, and
  `modsecurity_body::xml::Settings` has `arguments` and `document` in
  place of `into_args`.
- 2026-12-25: `modsecurity-debug` is `modsecurity-log`. With its feature
  `file` it also has `Logger`, `DebugLog` (still `modsecurity::DebugLog`)
  and `SharedFile`, which were the engine's. `JsonWriter` (was `JsonGen`)
  is in `modsecurity_codec::json_writer`.
- 2026-12-25: `Classes` is `modsecurity_codec::classes::Classes` (still
  re-exported by `modsecurity-transformations`), with its kinds public;
  `bits` and `from_bits` are gone. `VariableValue::classes` is in place of
  `byte_summary`.
- 2026-12-24: `modsecurity-operators` and `modsecurity-transformations` do
  not have SecLang's names. The operators are public types with
  constructors (`Rx::new(param, global)`, `Text::new(TextMatch::Contains,
  param)`, `VerifyNumber::new(Number::Cc, param)`, ...); `build` and
  `names` are gone. `Transformation::name` and `from_name` are gone.
- 2026-12-24: `modsecurity-variables` names no variable and does not
  depend on `modsecurity-seclang`. It has `SingleVariable`,
  `MultiVariable` (`with_names` is a builder method), `NamedVariables`
  (was `TxVariables`; `new` takes the collection's name),
  `VariableValue` and `Selector` (`Selector::regex` from a pattern, in
  place of `Selector::new` from the parser's selector).
  `TransactionVariables` is `modsecurity::transaction`'s; `Matches` and
  the table of the variables are internal to the engine.
- 2026-12-25: `modsecurity-variables`: names that say what is done.
  `MultiVariable` has `add` and `add_at` (were `set`, `set_at`,
  `set_with_len`), and `iter`, `get_all` and `last`, which lend the values
  (were `iter` with the keys, `resolve`, `resolve_key`, `resolve_first`),
  as have its `Names`. `SingleVariable` has `to_value` and
  `set_at(value, origin)` (were `evaluate_into`, `set_with_len`;
  `resolve_first` is gone). `VariableValue` has `full_name` and `origins`
  (were `key_with_collection`, `origin`; `reserve_origin` is gone).
- 2026-12-24: `modsecurity-seclang`: a setting directive is a
  `Setting` (one variant per directive, `Setting::name` for its keyword):
  `Directive::Setting { setting, value }`, and `SETTINGS` pairs each with
  its form. The hidden `statements_one_by_one` and `Statements::at_once`
  are gone: `statements` reads one statement at a time.
- 2026-12-24: `RulesBuilder::add_file`: a file in memory, which `Include`,
  `@pmFromFile` and the like find as one on the disk.
- 2026-12-24: the feature `pcre2`, on by default. A build with
  `default-features = false` that wants PCRE2 names it; without it the
  regular expressions are those of the crate fancy-regex, which differ
  (`docs/building.md`).

- 2026-12-24: the version is 3.0.19 (`MODSECURITY_VERSION`,
  `MODSECURITY_PATCHLEVEL`, `msc_who_am_i`, `MODSEC_BUILD`): the release
  of libmodsecurity this engine was last checked against.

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
