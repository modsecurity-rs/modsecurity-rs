//! Reads arbitrary bytes with the SecLang grammar alone
//! (`modsecurity-seclang`), without the engine: nothing is applied, so
//! every input is read, `Include` and file names too.
//!
//! It renders the input as the snapshot tests of the crate do (their
//! `tests/common/render.rs`), which reads it both ways the crate offers:
//! at once (`parse_file`) and statement by statement (`parse_statement`,
//! which the engine uses after a syntax error). Besides not panicking:
//!
//! - when the whole read succeeds, the statement-by-statement read gives
//!   the same statements; when it fails, so does the other (otherwise the
//!   engine would apply a file the grammar refuses, or refuse one it takes);
//! - each statement-by-statement read moves forward;
//! - every span is where its node is: statements in order inside the
//!   input, and each node inside its statement (a variable inside its
//!   target or macro, actions and macros in order, quoted values between
//!   their quotes).

#[path = "../../crates/modsecurity-seclang/tests/common/render.rs"]
#[allow(dead_code)] // `q` is for the snapshot tests.
mod render;

/// Runs one input.
pub fn run(data: &[u8]) {
    render::render(data);
}
