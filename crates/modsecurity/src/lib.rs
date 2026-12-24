//! libmodsecurity v3, the ModSecurity web application firewall engine, in
//! Rust.
//!
//! The API is a [`ModSecurity`] engine instance, the [`Rules`] a
//! [`RulesBuilder`] loads from SecLang configuration, and one inspection
//! per HTTP exchange:
//! [`inspection`] takes it stage by stage (the connection, the request
//! head and body, the response head and body) and each step answers with
//! the next stage or with the decision to interrupt the exchange.
//!
//! ```no_run
//! use modsecurity::inspection::{Blocked, Inspection};
//! use modsecurity::{ModSecurity, RulesBuilder};
//!
//! let engine = ModSecurity::new();
//! let mut rules = RulesBuilder::new();
//! rules.load_file("rules.conf".as_ref()).expect("valid rules");
//! let rules = rules.build();
//!
//! let outcome = (|| {
//!     let (client, server) = ("127.0.0.1:12345".parse().unwrap(), "127.0.0.1:80".parse().unwrap());
//!     let head = Inspection::new(&engine, &rules).connection(client, server)?;
//!     let body = head.request_head(b"GET", b"/?q=1", b"1.1", [("Host", "example.com")])?;
//!     body.finish().map(drop)
//! })();
//! if let Err(blocked) = outcome {
//!     println!("There is an intervention: status {}", blocked.intervention().status);
//! }
//! ```
//!
//! Underneath is a [`Transaction`], which a connector that keeps the state
//! itself feeds phase by phase and asks for an [`Intervention`]; the same
//! engine is offered to C as libmodsecurity's `msc_*` API by the
//! `modsecurity-capi` crate.

// The calls into C libraries are in the `modsecurity-native` crate.
#![forbid(unsafe_code)]

pub(crate) use modsecurity_log::{DebugSink, ms_dbg};

pub use crate::instance::{
    MODSECURITY_MAJOR, MODSECURITY_MINOR, MODSECURITY_PATCHLEVEL, MODSECURITY_VERSION, ModSecLogCb, ModSecurity,
    ServerLogEntry, ServerLogFormat,
};
pub use crate::intervention::Intervention;
pub use crate::rule::message::RuleMessage;
pub use crate::rules_set::{LoadError, Rules, RulesBuilder};
pub use crate::transaction::Transaction;
pub use modsecurity_log::DebugLog;

pub(crate) mod actions;
pub(crate) mod audit_log;
pub mod challenge;
/// The collections (the `modsecurity-collections` crate).
pub(crate) use modsecurity_collections as collection;
// Beside `src`, which has only the program. Not in `tests/`: they look at
// what is not public.
#[cfg(test)]
#[path = "../engine_tests/mod.rs"]
mod engine_tests;
pub(crate) mod eval;
#[cfg(feature = "http")]
mod http_support;
pub mod inspection;
pub(crate) mod instance;
pub(crate) mod intervention;
pub(crate) mod lua;
#[cfg(feature = "tower")]
pub mod middleware;
pub(crate) mod openapi;
pub(crate) mod operators;
pub(crate) mod parser;
pub(crate) mod records;
pub(crate) mod rule;
pub(crate) mod rules_set;
pub(crate) mod run_time_string;
pub(crate) mod transaction;
pub(crate) mod utils;
pub(crate) mod variables;

/// Internals the test utilities of this repository (`src/bin/`,
/// `fuzz/`) drive directly. Not part of the API: they change without
/// notice.
#[doc(hidden)]
pub mod internal {
    pub use crate::actions::transformation::Transformation;
    pub use crate::operators::operator::{Operator, instantiate as instantiate_operator};
    /// Audit log encryption: the private key, and the entries' decryption
    /// (`modsec-audit-decrypt`).
    #[cfg(feature = "audit-log-encryption")]
    pub mod audit_log_encryption {
        pub use crate::audit_log::encryption::{PrivateKey, decrypt_entry};
    }

    use crate::actions::RuleAction;
    use crate::rule::{Rule, RuleActions, RuleKind};
    use crate::{RuleMessage, Rules, RulesBuilder, Transaction};

    /// `@detectSQLi` and `@detectXSS` with a detector whose parser fails on
    /// every input (the unit suite's `libinjection_override: error`);
    /// `None` for another operator.
    pub fn operator_with_a_failing_detector(name: &str) -> Option<Operator> {
        use modsecurity_operators::libinjection_adapter::Detection;
        use modsecurity_operators::{DetectSQLi, DetectXSS};
        let matcher: Box<dyn modsecurity_operators::Operator> = match name.to_ascii_lowercase().as_str() {
            "detectsqli" => Box::new(DetectSQLi::with_detector(|_| Detection::ParserError)),
            "detectxss" => Box::new(DetectXSS::with_detector(|_| Detection::ParserError)),
            _ => return None,
        };
        Some(Operator::Matcher(matcher))
    }

    /// Whether `op` matches `input`, evaluated alone in `t` as the
    /// operator of a rule that captures (`TX:0`) when `capture` is set.
    pub fn evaluate_operator(op: &Operator, t: &mut Transaction<'_>, input: &[u8], capture: bool) -> bool {
        let actions = if capture { vec![RuleAction::Capture] } else { Vec::new() };
        let rule = Rule::new(RuleActions { actions, ..Default::default() }, "dummy.conf", 0, RuleKind::SecAction);
        let mut rm = RuleMessage::new(&rule);
        op.evaluate(&mut crate::operators::operator::MatchContext::new(t, &rule, &mut rm, None), input)
    }

    /// The path of `SecAuditLog`.
    pub fn audit_log_path(rules: &Rules) -> &str {
        rules.properties.audit_log.log()
    }

    /// Takes the parser errors collected so far.
    pub fn take_parser_error(rules: &mut RulesBuilder) -> String {
        rules.take_parser_error()
    }
}

/// Connectors share one `ModSecurity` and one `Rules` between worker
/// threads and may move transactions between threads; this keeps those
/// guarantees checked at compile time.
#[cfg(test)]
#[test]
fn thread_safety() {
    fn send_sync<T: Send + Sync>() {}
    fn send<T: Send>() {}
    send_sync::<instance::ModSecurity>();
    send_sync::<rules_set::Rules>();
    send::<rules_set::RulesBuilder>();
    send::<transaction::Transaction<'static>>();
}

/// Compiles the Rust example of `docs/building.md` as a doctest.
#[cfg(doctest)]
#[doc = include_str!("../../../docs/building.md")]
struct BuildingDocDoctests;
