//! Data structures and parsers that reproduce the observable behavior of
//! the C++ libmodsecurity, quirks included. They are separate from the
//! engine because that is all they have in common: each one exists so that
//! results (accepted input, messages) stay
//! what the C++ library gives, where a standard Rust equivalent would
//! differ.
//!
//! - [`json`]: a JSON reader and writer that accept and produce what yajl
//!   does;
//! - [`chars`]: byte classes and string helpers with the corner cases of
//!   their C and C++ counterparts, shared by the engine and its crates;
//! - [`cnum`]: the integer a text starts with, as C's `strtoll` and `atoll` read it;
//! - [`errno`]: the text of an error number, as C's `strerror` gives it.

#![forbid(unsafe_code)]

pub mod chars;
pub mod cnum;
pub mod errno;
pub mod json;
