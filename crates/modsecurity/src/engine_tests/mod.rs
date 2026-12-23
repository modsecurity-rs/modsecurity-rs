//! Tests of the engine as a whole: a configuration written in SecLang, a
//! request, and what the transaction became.
//!
//! They are here, and not in the file of the action or the variable they are
//! about, because what they check takes the parser, the plan, the evaluation
//! and the collections together. The tests inside a source file call the
//! functions of that file, with an input and the value expected, as those of
//! `modsecurity-operators` and `modsecurity-transformations` do.

#[cfg(feature = "maxmind")]
mod asn_lookup_db;
mod audit_log;
mod challenge;
mod embedding;
mod failures;
#[cfg(feature = "maxmind")]
mod geo_lookup_db;
mod interventions;
#[cfg(feature = "lua")]
mod lua;
#[cfg(feature = "openapi")]
mod openapi;
mod operators;
mod plan;
mod rules;
mod transaction;
mod variables;
