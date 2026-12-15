//! Byte encodings shared by the engine, its body processors and the
//! transformations:
//!
//! - [`hex`]: hexadecimal digits and pairs;
//! - [`url`]: `%XX` (and `+`) decoding, in place;
//! - [`base64`]: encoding, and strict and forgiving decoding;
//! - [`find`]: the search for the next byte of a small set;
//! - [`in_place`]: the loop of the decoders whose escapes decode to at
//!   most one byte, which these and the transformations' decoders share.
//!
//! Nothing here reads a value as a C string: a caller that must stop at a
//! NUL byte cuts the value first.

#![forbid(unsafe_code)]

pub mod base64;
pub mod find;
pub mod hex;
pub mod in_place;
pub mod url;
