//! The fuzz targets that take plain bytes, as functions: the targets in
//! `fuzz_targets/` call them, and so does the test of the engine that
//! replays `regressions/` on every `cargo test`
//! (`crates/modsecurity/tests/fuzz_regressions.rs`).

pub mod body;
pub mod openapi;
pub mod seclang;
pub mod transformations;
