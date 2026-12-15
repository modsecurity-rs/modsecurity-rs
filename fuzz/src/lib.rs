//! The fuzz targets that take plain bytes, as functions: the targets in
//! `fuzz_targets/` call them, and so do the tests that replay
//! `regressions/` on every `cargo test` (`tests/fuzz_regressions.rs` of the
//! engine, the transformations and the SecLang syntax crates).

pub mod body;
pub mod openapi;
pub mod seclang;
pub mod seclang_syntax;
pub mod transformations;
