//! Tests of the engine as a whole: a configuration written in SecLang, a
//! request, and what the transaction became.
//!
//! They are here, and not in the file of the action or the variable they are
//! about, because what they check takes the parser, the plan, the evaluation
//! and the collections together. The tests inside a source file call the
//! functions of that file, with an input and the value expected, as those of
//! `modsecurity-operators` and `modsecurity-transformations` do.

mod actions;
#[cfg(feature = "maxmind")]
mod asn_lookup_db;
mod audit_log;
mod challenge;
mod embedding;
mod failures;
#[cfg(feature = "maxmind")]
mod geo_lookup_db;
mod interventions;
mod jwt;
#[cfg(feature = "lua")]
mod lua;
#[cfg(feature = "openapi")]
mod openapi;
mod plan;
mod rules;
pub(crate) mod support;
mod transaction;
mod variables;

use crate::engine_tests::support::rules_with_log;
use crate::instance::ModSecurity;
use crate::rule_set::Rules;
use crate::transaction::Transaction;

/// The rules of `conf` with the rule engine on, and a debug log kept in
/// memory (`support::has_log`).
fn load(conf: &str) -> Rules {
    let mut rules = rules_with_log().0;
    rules.load(&format!("SecRuleEngine On\n{conf}")).unwrap_or_else(|e| panic!("{conf}: {e}"));
    rules.build()
}

/// What `look` sees in the transaction of a `GET` of `uri` under `conf`,
/// once the request headers were processed (phase 1).
fn get<R>(conf: &str, uri: &str, look: impl FnOnce(&mut Transaction<'_>) -> R) -> R {
    let (ms, rules) = (ModSecurity::new(), load(conf));
    let mut t = Transaction::new(&ms, &rules, None);
    t.process_connection("192.0.2.1", 1234, "192.0.2.2", 80);
    t.process_uri(uri.as_bytes(), b"GET", b"1.1");
    t.process_request_headers();
    look(&mut t)
}

/// The status a `GET` of `uri` is answered with under `conf`; `None` when no
/// rule intervened.
fn status(conf: &str, uri: &str) -> Option<u16> {
    get(conf, uri, |t| t.intervention().map(|it| it.status))
}

/// The value of `TX:key`.
fn tx(t: &Transaction<'_>, key: &str) -> Option<String> {
    t.tx.get(key.as_bytes()).map(|value| String::from_utf8_lossy(value).into_owned())
}
