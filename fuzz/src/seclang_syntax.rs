//! Reads arbitrary bytes with the SecLang grammar alone
//! (`modsecurity-seclang`), without the engine: nothing is applied, so
//! every input is read, `Include` and file names too.
//!
//! It renders the input as the snapshot tests of the crate do (their
//! `tests/common/render.rs`), reading it as the engine does
//! (`statements`). Besides not panicking:
//!
//! - each statement read moves forward;
//! - every span is where its node is: statements in order inside the
//!   input, and each node inside its statement (a variable inside its
//!   target or macro, actions and macros in order, quoted values between
//!   their quotes).

#[path = "../../crates/modsecurity-seclang/tests/common/render.rs"]
mod render;

/// Runs one input.
pub fn run(data: &[u8]) {
    render::render(data);
}
